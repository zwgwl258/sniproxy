"""Runtime fallback-group circuit breaker; never restarts the production proxy."""
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import threading
import time

from panel import CONFIG, atomic_write, rule_groups, load_group_dns, group_primary, rule_token

spec = importlib.util.spec_from_file_location("benchmark", Path(__file__).with_name("dns-benchmark.py"))
benchmark = importlib.util.module_from_spec(spec)
spec.loader.exec_module(benchmark)
RUNTIME = Path("/run/sniproxy-dns-runtime")
STATE = Path("/etc/sniproxy-managed/dns-runtime.json")
SOCKET = Path("/run/sniproxy-dns-health/events.sock")
HEALTH_INTERVAL = 15
PRIMARY_INTERVAL = 60
FALLBACK_INTERVAL = 120
RECOVERY_SUCCESSES = 3


def read_json(path, report=False):
    try:
        text = path.read_text(encoding="utf-8")
        return json.loads(text.rsplit("\n", 1)[1] if report else text)
    except (OSError, ValueError, IndexError):
        return {}


def route_text(groups, now):
    routes = []
    for key, group in groups.items():
        if not group.get("preferred"):
            continue
        if group.get("patterns"):
            routes.extend(f"@{pattern.encode('utf-8').hex()} {group['preferred']} !\n"
                          for pattern in group["patterns"])
        else:
            routes.extend(f"{domain} {group['preferred']} !\n" for domain in key.split(","))
    return ("".join(routes) + "\n" + json.dumps(dict(groups=groups, time=now))).encode()


def suspicious(stats):
    completed = stats["connected"] + stats["failed"]
    return ((completed >= 30 and stats["failed"] / completed >= .5) or
            stats["pending"] >= 100 or
            (stats["connected"] >= 30 and stats["reset"] / stats["connected"] >= .5))


def metrics(events):
    counts = {k: sum(e[1] == k for e in events)
              for k in ("started", "connected", "failed", "cancelled", "reset")}
    counts["pending"] = max(0, counts["started"] - counts["connected"] -
                            counts["failed"] - counts["cancelled"])
    passed = [e[2] for e in events if e[1] == "connected"]
    counts["connect_ms"] = round(sum(passed) / len(passed)) if passed else None
    counts["upstreams"] = sorted({e[3] for e in events if e[1] in ("failed", "reset")})[:8]
    return counts


class Policy:
    def __init__(self, probe=benchmark.measure):
        self.probe = probe

    def check(self, key, group, stats, failing, servers, now, allow_probe=True, confirmed=False):
        """Two consecutive 15-second windows, then verify before switching."""
        group["live"] = stats
        group["checks"] = 2 if confirmed else (group.get("checks", 0) + 1 if suspicious(stats) else 0)
        group.setdefault("cooldown", {})
        if group["checks"] < 2:
            group["status"] = "疑似故障，等待复核" if group["checks"] else "稳定保持（无流量不代表已验证健康）"
            return False
        if not allow_probe:
            group["status"] = "真实连接异常，等待限量复测"
            return False
        current = group["preferred"]
        members = group.get("members", key.split(","))
        # Check the hostnames actually failing, not just the group's homepage.
        targets = list(dict.fromkeys([*failing, *group.get("last_failure_hosts", []), *members]))[:3]
        if not targets:
            group["status"] = "等待真实域名样本，暂不猜测复杂正则域名"
            return False
        group["last_failure_hosts"] = targets
        candidates = list(dict.fromkeys([*group.get("standby", []), *servers]))
        candidates = [ip for ip in candidates if ip in servers and ip != current and ip != group.get("primary") and
                      group["cooldown"].get(ip, 0) <= now][:3]
        if not candidates:
            group["status"] = "故障告警：没有可复测的备用，保留当前 DNS"
            return False
        # Repeat twice: one failed synthetic request is insufficient evidence.
        def verify(server):
            return [self.probe(server, targets) for _ in range(2)]
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = dict(zip([current, *candidates], pool.map(verify, [current, *candidates])))
        def passed(server):
            # An API's expected 401/403/404/405 is not a TCP/TLS outage.
            return all(all(ms is not None or 100 <= r.get("status", [0] * len(r["proxy"]))[i] < 500
                           for i, ms in enumerate(r["proxy"])) for r in results[server])
        if passed(current):
            group["status"] = "真实连接异常，但原线路复测通过；保留并告警"
            group["checks"] = 0
            return False
        bad_addresses = {address for run in results[current]
                         for i, answers in enumerate(run.get("addresses", []))
                         if run["proxy"][i] is None for address in answers}
        healthy = [ip for ip in candidates if passed(ip) and not any(
            bad_addresses.intersection(answers) for run in results[ip]
            for answers in run.get("addresses", []))]
        group["last_probe"] = now
        if not healthy:
            group["status"] = "故障告警：备用未连续通过，保留当前 DNS"
            return False
        chosen = healthy[0]  # Keep the scheduled backup ranking, not one-shot speed.
        group["cooldown"][current] = now + 600
        group.update(preferred=chosen, checks=0, switched=now,
                     previous=current, status="整组故障切换，新连接生效，旧连接保持",
                     reason=f"{current} 真实连接异常且复测失败，备用 {chosen} 连续通过")
        return True

    def maintain(self, key, group, stats, failing, servers, now):
        primary = group.get("primary", "")
        if not primary:
            return self.check(key, group, stats, failing, servers, now)
        targets = list(dict.fromkeys([*failing, *group.get("last_failure_hosts", []),
                                      *group.get("members", [])]))[:3]
        if not targets:
            group["status"] = "等待真实访问域名样本，复杂正则不猜测域名"
            return False
        sample = self.probe(primary, targets)
        passed = bool(sample["proxy"]) and all(
            ms is not None or 100 <= sample.get("status", [0] * len(sample["proxy"]))[i] < 500
            for i, ms in enumerate(sample["proxy"]))
        group["last_primary_check"] = now
        if group["preferred"] != primary:
            group["recovery"] = group.get("recovery", 0) + 1 if passed else 0
            group["status"] = f"使用兜底；指定 DNS 恢复复核 {group['recovery']}/{RECOVERY_SUCCESSES}"
            if group["recovery"] >= RECOVERY_SUCCESSES:
                previous = group["preferred"]
                group.update(preferred=primary, previous=previous, switched=now, recovery=0,
                             primary_failures=0, checks=0, status="指定 DNS 连续恢复，已整组切回",
                             reason=f"指定 DNS {primary} 连续 {RECOVERY_SUCCESSES} 次复核通过，自动切回")
                group.setdefault("cooldown", {}).pop(primary, None)
                return True
            # A failed fallback may move to another fallback, but the primary
            # can only return through three separated successful recovery checks.
            if suspicious(stats):
                return self.check(key, group, stats, failing, servers, now)
            return False
        group["primary_failures"] = 0 if passed else group.get("primary_failures", 0) + 1
        if passed:
            group["status"] = "指定 DNS 复核正常，保持指定 DNS"
            return False
        if group["primary_failures"] < 2 and group.get("checks", 0) < 2:
            group["status"] = "指定 DNS 复核异常，等待再次确认"
            return False
        return self.check(key, group, stats, failing, servers, now, confirmed=True)


def main():
    SOCKET.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    SOCKET.unlink(missing_ok=True)
    events = deque(maxlen=200000)
    lock = threading.Lock()
    main_pid = [0]
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    sock.bind(str(SOCKET))
    os.chmod(SOCKET, 0o666)
    sock.settimeout(1)

    def receive():
        while True:
            try:
                data, ancillary, flags, _ = sock.recvmsg(512, socket.CMSG_SPACE(12))
                credentials = [struct.unpack("3i", value[:12])[0] for level, kind, value in ancillary
                               if level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS]
                if flags or not main_pid[0] or credentials != [main_pid[0]]:
                    continue
                fields = data.decode("ascii").split()
                if len(fields) not in (5, 6):
                    continue
                event, dns, ip, host, elapsed = fields[:5]
                token = fields[5] if len(fields) == 6 else "-"
                if event not in ("started", "connected", "failed", "cancelled", "reset"):
                    continue
                ipaddress.ip_address(dns)
                if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,253}", host):
                    continue
                with lock:
                    events.append((time.monotonic(), event, float(elapsed), ip,
                                   host.lower().rstrip("."), dns, token))
            except socket.timeout:
                continue
            except (ValueError, UnicodeError):
                continue

    threading.Thread(target=receive, daemon=True).start()
    groups = read_json(STATE).get("groups", {})
    for group in groups.values():
        group["recovery"] = 0
    policy = Policy()
    verifier = ThreadPoolExecutor(max_workers=2)
    pending, attempts = {}, {}
    while True:
        started, now = time.monotonic(), time.time()
        try:
            pid = int(subprocess.check_output(["systemctl", "show", "-p", "MainPID", "--value",
                                               "sniproxy-managed.service"], timeout=3).strip())
            if pid != main_pid[0]:
                with lock:
                    events.clear()
                main_pid[0] = pid
            config = CONFIG.read_text(encoding="utf-8")
            settings = load_group_dns()
            _, servers = benchmark.targets(config)
            definitions = rule_groups(config)
            report = read_json(benchmark.REPORT, True)
            changed = False
            for key, task in list(pending.items()):
                future, incumbent, old_config, old_settings = task
                if future.done():
                    del pending[key]
                    try:
                        result, switched = future.result()
                    except (OSError, ValueError, subprocess.SubprocessError) as error:
                        print(f"DNS group verification: {error}", flush=True)
                        continue
                    if (config == old_config and settings == old_settings and
                            groups.get(key, {}).get("preferred") == incumbent):
                        groups[key] = result
                        changed |= switched
            with lock:
                while events and events[0][0] < started - 60:
                    events.popleft()
                window = list(events)
            owners, tokens = {}, {}
            for definition in definitions:
                for host in definition["members"]:
                    owners[host] = definition["key"]
                for pattern in definition["patterns"]:
                    tokens[rule_token(pattern)] = definition["key"]
            group_events = {}
            for event in window:
                key = tokens.get(event[6])
                host = event[4]
                while not key and host:
                    key = owners.get(host)
                    host = host.partition(".")[2]
                if key:
                    group_events.setdefault(key, []).append(event)
            valid, candidates = {}, []
            for definition in definitions:
                key = definition["key"]
                primary = group_primary(definition, settings)
                measured = report.get("groups", {}).get(key, {})
                previous = groups.get(key, {})
                group = previous.copy()
                if group.get("primary", "") != primary:
                    group = dict(preferred=primary, primary=primary, checks=0, recovery=0,
                                 reason="手动指定 DNS 已更新，优先使用指定 DNS")
                pool = [*servers, *([primary] if primary else [])]
                if group.get("preferred") not in pool:
                    selected = primary or (measured.get("preferred") if measured.get("preferred") in servers else "")
                    group["preferred"] = selected or (servers[0] if servers else "")
                group.update(primary=primary, members=definition["members"], patterns=definition["patterns"],
                             label=definition["label"], standby=measured.get("standby", list(servers)))
                selected = [e for e in group_events.get(key, []) if e[5] == group["preferred"]]
                failing = list(dict.fromkeys(e[4] for e in selected if e[1] in ("failed", "reset")))
                if failing:
                    group["last_failure_hosts"] = failing[:3]
                # Actual hostnames are available even for non-derivable regexes.
                if not group["members"] and selected:
                    group["members"] = list(dict.fromkeys(e[4] for e in selected))[:3]
                stats = metrics(selected)
                group["live"] = stats
                group["checks"] = group.get("checks", 0) + 1 if suspicious(stats) else 0
                if primary and group["preferred"] != primary:
                    group["status"] = f"使用兜底；指定 DNS 恢复复核 {group.get('recovery', 0)}/{RECOVERY_SUCCESSES}"
                elif primary:
                    group["status"] = "保持指定 DNS" if not group["checks"] else "指定 DNS 连接异常，等待复核"
                else:
                    group["status"] = "全局兜底（未指定组 DNS）" if servers else "无指定 DNS／兜底，使用默认 DNS"
                valid[key] = group
                interval = PRIMARY_INTERVAL if primary else FALLBACK_INTERVAL
                if (pid and group["preferred"] and key not in pending and
                        now - attempts.get(key, 0) >= interval and (primary or group["checks"] >= 2)):
                    candidates.append((attempts.get(key, 0), key, stats, failing))
            for _, key, stats, failing in sorted(candidates)[:max(0, 2 - len(pending))]:
                attempts[key] = now
                candidate = json.loads(json.dumps(valid[key]))
                incumbent = candidate["preferred"]
                def verify(key=key, candidate=candidate, stats=stats, failing=failing, servers=servers, now=now):
                    switched = policy.maintain(key, candidate, stats, failing, servers, now)
                    return candidate, switched
                pending[key] = (verifier.submit(verify), incumbent, config, settings.copy())
            if CONFIG.read_text(encoding="utf-8") == config and load_group_dns() == settings:
                changed |= (set(valid) != set(groups) or any(
                    (g.get("preferred"), g.get("primary")) !=
                    (groups.get(k, {}).get("preferred"), groups.get(k, {}).get("primary")) for k, g in valid.items()))
                groups = valid
                atomic_write(RUNTIME, route_text(groups, time.time()), mode=0o644)
                if changed:
                    atomic_write(STATE, json.dumps(dict(groups=groups)).encode(), mode=0o600)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print(f"DNS health monitor: {error}", flush=True)
        time.sleep(max(.1, HEALTH_INTERVAL - (time.monotonic() - started)))


if __name__ == "__main__":
    main()
