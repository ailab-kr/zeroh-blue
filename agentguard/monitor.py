"""상시 감시 — 경보 전용(자동 일시정지·종료 없음).

센서               방식                              간격     역할
--------------------------------------------------------------------------------------
프로세스(EDR)       psutil 폴링((pid, 생성시각) 기준)     0.5초    Sigma + 내장 행위 규칙 + AI CLI 악용 + 명령 규칙
실행파일 검사(AV)   새 프로세스 이미지가 사용자 쓰기 폴더    비동기    YARA/휴리스틱/Defender → 경보
다운로드 검사(AV)   watchdog                            이벤트   다운로드·바탕화면 새 파일 → 경보
랜섬웨어            watchdog, O(1) 카운터               이벤트   미끼(선택)·랜섬노트·확장자·엔트로피 → 경보
지속성              레지스트리 Run 키·시작프로그램         5초     새 자동실행 항목 → 경보
AI 에이전트 설정     해시 비교                          2초     설정 변조 → 경보
노출 포트           net_connections                    30초    AI 서버 0.0.0.0 노출 → 경보

폴링은 짧게 사는 프로세스를 놓칠 수 있다. Sysmon 연동(2단계)에서 이벤트 기반으로 교체한다.
"""
from __future__ import annotations

import hashlib
import json
import os
import queue
import re
import threading
import time
from pathlib import Path

from .config import BASELINE_PATH, HOME, load_config
from .engine import RULES, Finding, analyze_command, _decide
from .notify import alert
from .scanners import check_config, scan_ports, watched_files

SHELLS = {"powershell.exe", "pwsh.exe", "cmd.exe", "bash", "bash.exe", "sh", "zsh", "wsl.exe", "node.exe", "node",
          "python.exe", "python", "python3", "bun.exe", "curl.exe", "certutil.exe", "mshta.exe", "rundll32.exe",
          "regsvr32.exe", "wscript.exe", "cscript.exe", "bitsadmin.exe", "wmic.exe", "vssadmin.exe", "wbadmin.exe",
          "bcdedit.exe", "schtasks.exe", "reg.exe", "netsh.exe", "fsutil.exe", "cipher.exe", "msiexec.exe"}
MAX_SCANNED = 20000


def _is_ai_cli(name: str, cmdline: str) -> str | None:
    cfg = RULES["ai_cli"]
    base = name.lower().removesuffix(".exe").removesuffix(".cmd")
    if base in cfg["names"] and len(base) >= 3:
        return base
    low = cmdline.lower()
    for m in cfg["markers"]:
        if m in low:
            return m
    return None


def _parent_chain(proc) -> list[str]:
    """부모 체인. PID 재사용 방지를 위해 부모 생성시각이 자식보다 늦으면 멈춘다."""
    out = []
    try:
        child_ct = proc.create_time()
        for p in proc.parents()[:6]:
            try:
                if p.create_time() > child_ct + 1:
                    break
                out.append(f"{p.name()} {' '.join(p.cmdline())[:160]}".lower())
                child_ct = p.create_time()
            except Exception:  # noqa: BLE001
                out.append(p.name().lower())
    except Exception:  # noqa: BLE001
        pass
    return out


def ai_cli_findings(proc, name: str, cmd: str, parent_cmd: str = "") -> list[Finding]:
    ai = _is_ai_cli(name, cmd)
    if not ai:
        return []
    flags = [f for f in RULES["ai_cli"]["bypass_flags"] if f in cmd]
    chain = _parent_chain(proc) if proc is not None else []
    if parent_cmd and not chain:
        chain = [parent_cmd.lower()]
    noninteractive = [p for p in chain if any(k in p for k in RULES["ai_cli"]["noninteractive_parents"])]
    if flags and noninteractive:
        return [Finding("R001", "critical", "ai_cli_abuse",
                        f"패키지 설치 과정에서 AI CLI({ai})가 권한 우회 플래그({', '.join(flags)})로 실행됨 — 공급망 악성코드 패턴",
                        noninteractive[0][:120], "L0")]
    if flags:
        return [Finding("R002", "medium", "auto_approve", f"AI CLI({ai})가 권한 확인 없이 실행 중({', '.join(flags)})", cmd[:160], "L0")]
    if noninteractive and any(x in f" {cmd} " for x in (" -p ", " --print ", " exec ", " --prompt ")):
        return [Finding("R003", "high", "ai_cli_abuse", f"패키지 설치 과정에서 AI CLI({ai})가 비대화형으로 실행됨", noninteractive[0][:120], "L0")]
    return []


def _hash(p: Path) -> str | None:
    try:
        return hashlib.sha256(p.read_bytes()).hexdigest()
    except OSError:
        return None


def _finding_keys(items) -> set[str]:
    return {f"{i.title}|{f.rule_id}" for i in items for f in i.findings if f.severity != "info"}


class Monitor:
    def __init__(self, project_dirs: list[Path] | None = None, quiet: bool = False, sensors: set[str] | None = None,
                 ransomware_dirs: list[Path] | None = None, download_dirs: list[Path] | None = None,
                 canaries: bool = False):
        cfg = load_config()
        self.cfg = {"process_interval": 0.5, "config_interval": 2.0, "port_interval": 30.0, "persist_interval": 5.0,
                    **cfg.get("monitor", {})}
        self.sensors = sensors or {"process", "av", "ransomware", "persistence", "config", "ports", "downloads", "context"}
        self.quiet = quiet
        self.allow = cfg.get("allowlist", [])
        self.canaries = canaries
        self.self_pid = os.getpid()
        self.stats = {"processes": 0, "proc_ms": 0.0, "av_scans": 0, "alerts": 0}
        self.targets = watched_files(project_dirs)
        self.hashes = {str(p): _hash(p) for _a, p, _k in self.targets}
        self.known_findings = {str(p): _finding_keys(check_config(a, p, k)) if p.is_file() else set() for a, p, k in self.targets}
        self.exposed = {i.path for i in scan_ports() if any(f.rule_id == "N001" for f in i.findings)} if "ports" in self.sensors else set()
        HOME.mkdir(parents=True, exist_ok=True)
        BASELINE_PATH.write_text(json.dumps(self.hashes, indent=1), encoding="utf-8")

        self.sigma = None
        self.sigma_load_ms = 0
        if "process" in self.sensors:
            from .edr import SigmaEngine
            t = time.perf_counter()
            self.sigma = SigmaEngine()
            self.sigma_load_ms = int((time.perf_counter() - t) * 1000)
        self.scanner = None
        self.av_q: queue.Queue = queue.Queue(maxsize=1000)
        if "av" in self.sensors or "downloads" in self.sensors:
            from .av import Scanner
            self.scanner = Scanner()
        from .edr import read_run_keys
        self.run_keys = read_run_keys() if "persistence" in self.sensors else {}
        self.rw = None
        self.ransomware_dirs = ransomware_dirs
        self.download_dirs = download_dirs or [p for p in (Path.home() / "Downloads", Path.home() / "Desktop") if p.is_dir()]
        self.seen: set[tuple[int, float]] = set()
        self.scanned: set[tuple[str, int, int]] = set()
        self._observers = []
        self._stop = threading.Event()
        self.sysmon = None
        self.sysmon_reason = "프로세스 센서 꺼짐"
        self.attribution = None
        if "process" in self.sensors:
            from . import sysmon
            ok, self.sysmon_reason = sysmon.available()
            if ok:
                self.attribution = sysmon.FileAttribution()
                self.sysmon = sysmon.SysmonSource(self.evaluate_process, self._on_file, self._on_registry)

    # ------------------------------------------------------------ Sysmon 전용 핸들러

    def _on_file(self, eid: int, data: dict) -> None:
        try:
            pid = int(data.get("ProcessId") or 0)
        except ValueError:
            pid = 0
        self.attribution.add(data.get("TargetFilename"), data.get("Image"), pid)

    def _on_registry(self, eid: int, data: dict) -> None:
        obj = data.get("TargetObject") or ""
        if eid != 13 or not re.search(r"\\CurrentVersion\\(Run|RunOnce|Policies\\Explorer\\Run)\\", obj, re.I):
            return
        val = data.get("Details") or ""
        fs = analyze_command(val).findings or [Finding("E001", "medium", "persistence", "로그온 시 자동 실행 항목 추가", val[:160], "EDR")]
        fs.append(Finding("E002", "info", "attribution", f"등록한 프로세스: {data.get('Image')} (pid {data.get('ProcessId')})", "", "EDR"))
        v = _decide(fs, val, "persistence")
        self._alert(v.action if v.action != "ALLOW" else "WARN", "지속성", f"자동실행 등록: {obj[-120:]} = {val[:100]}", v.findings)
        exe = None
        from .edr import exe_from_command
        exe = exe_from_command(val)
        if exe and self.scanner and os.path.isfile(exe):
            self._enqueue(("exec", exe))

    def _alert(self, action, source, title, findings, extra=None):
        self.stats["alerts"] += 1
        alert(action, source, title, findings, extra, quiet=self.quiet)

    def _enqueue(self, item) -> None:
        try:
            self.av_q.put_nowait(item)
        except queue.Full:
            pass  # 폭주 시 버림(감시가 PC를 느리게 만들지 않도록)

    # ------------------------------------------------------------ 프로세스(EDR)

    def inspect(self, proc) -> None:
        """폴링 경로: psutil 프로세스 → 이벤트."""
        from .edr import process_event
        if proc.pid == self.self_pid:
            return  # 자기 자신만 PID로 제외(문자열 기반 예외는 우회 수단이 되므로 쓰지 않음)
        ev = process_event(proc)
        if ev:
            self.evaluate_process(ev, proc)

    def evaluate_process(self, ev: dict, proc=None) -> None:
        """폴링·Sysmon 공통 판정."""
        from .edr import allowlisted, builtin_rules, needs_av_scan
        if ev.get("ProcessId") == self.self_pid:
            return
        if proc is None and ev.get("ProcessId"):
            try:
                import psutil
                proc = psutil.Process(ev["ProcessId"])
            except Exception:  # noqa: BLE001  이미 종료됨
                proc = None
        t = time.perf_counter()
        name, cmd = ev.get("Name", ""), ev.get("CommandLine", "")
        findings = ai_cli_findings(proc, name, cmd, ev.get("ParentCommandLine") or "") + builtin_rules(ev)
        if self.sigma and not (self.allow and allowlisted(Finding("SIGMA:*", "info", "", ""), ev, self.allow)):
            findings += self.sigma.evaluate(ev)  # 허용목록에 걸리는 프로세스는 Sigma 평가 자체를 생략(성능)
        if name.lower() in SHELLS or findings:
            findings += [f for f in analyze_command(cmd).findings
                         if not (f.rule_id == "C001" and any(x.rule_id.startswith("R") for x in findings))]
        if self.allow:
            findings = [f for f in findings if not allowlisted(f, ev, self.allow)]
        self.stats["processes"] += 1
        self.stats["proc_ms"] += (time.perf_counter() - t) * 1000
        if findings:
            v = _decide(findings, cmd, "process")
            if v.action != "ALLOW" or any(f.severity != "info" for f in findings):
                self._alert(v.action if v.action != "ALLOW" else "INFO", "프로세스",
                            f"{name} (pid {ev.get('ProcessId')}) {cmd[:140]}", v.findings,
                            {"parent": ev.get("ParentImage") or "", "image": ev.get("Image") or "",
                             "hashes": ev.get("Hashes") or "", "source": "sysmon" if self.sysmon else "poll"})
        if self.scanner and "av" in self.sensors and needs_av_scan(ev):
            self._enqueue(("exec", ev["Image"]))

    def tick_processes(self) -> None:
        import psutil
        current: set[tuple[int, float]] = set()
        for p in psutil.process_iter(["create_time"]):
            key = (p.pid, p.info.get("create_time") or 0.0)
            current.add(key)
            if key not in self.seen:
                try:
                    self.inspect(p)
                except psutil.Error:
                    pass
        self.seen = current

    # ------------------------------------------------------------ AV 작업자(경보만)

    def _av_worker(self) -> None:
        while not self._stop.is_set():
            try:
                kind, path = self.av_q.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                st = os.stat(path)
            except OSError:
                continue
            key = (path, st.st_size, st.st_mtime_ns)
            if key in self.scanned:
                continue
            if len(self.scanned) > MAX_SCANNED:
                self.scanned.clear()
            self.scanned.add(key)
            if kind == "file":
                time.sleep(1.0)  # 다운로드가 끝나기를 잠시 기다림
            try:
                r = self.scanner.scan_file(Path(path), force_target=(kind == "exec"))
            except Exception:  # noqa: BLE001
                continue
            self.stats["av_scans"] += 1
            if r.verdict in ("MALICIOUS", "SUSPICIOUS"):
                hint = Finding("V400", "info", "response", "자동 대응 없음. 실행 중이면 `agentguard suspend <pid>`, 파일은 직접 격리·삭제", "", "AV")
                self._alert("BLOCK" if r.verdict == "MALICIOUS" else "WARN", "안티바이러스",
                            f"{'악성' if r.verdict == 'MALICIOUS' else '의심'} 파일: {path}", list(r.findings) + [hint], {"sha256": r.sha256})

    def _start_downloads_watch(self) -> None:
        from watchdog.events import FileSystemEventHandler
        from watchdog.observers import Observer
        from .av import is_target
        mon = self

        class H(FileSystemEventHandler):
            def on_created(self, e):
                if not e.is_directory and is_target(Path(e.src_path)):
                    mon._enqueue(("file", e.src_path))

            def on_moved(self, e):
                if not e.is_directory and is_target(Path(e.dest_path)):
                    mon._enqueue(("file", e.dest_path))

        obs = Observer()
        for d in self.download_dirs:
            obs.schedule(H(), str(d), recursive=False)
        obs.start()
        self._observers.append(obs)

    # ------------------------------------------------------------ 지속성

    def tick_persistence(self) -> None:
        from .edr import exe_from_command, read_run_keys
        now = read_run_keys()
        for key, val in now.items():
            if self.run_keys.get(key) == val:
                continue
            if self.sysmon and not key.startswith("Startup\\"):
                continue  # 레지스트리 Run 키는 Sysmon EID 13이 즉시(등록 프로세스까지) 보고한다
            fs = analyze_command(val).findings
            exe = exe_from_command(val)
            if exe and self.scanner and os.path.isfile(exe):
                self._enqueue(("exec", exe))
            fs = fs or [Finding("E001", "medium", "persistence", "로그온 시 자동 실행 항목 추가", val[:160], "EDR")]
            v = _decide(fs, val, "persistence")
            self._alert(v.action if v.action != "ALLOW" else "WARN", "지속성", f"새 자동실행 등록: {key} = {val[:120]}", v.findings)
        self.run_keys = now

    # ------------------------------------------------------------ 설정·포트

    def tick_configs(self) -> None:
        for agent, p, kind in self.targets:
            h = _hash(p)
            key = str(p)
            if h == self.hashes.get(key):
                continue
            self.hashes[key] = h
            if h is None:
                self._alert("INFO", "설정 감시", f"{agent} 설정 파일 삭제됨: {p}", [])
                self.known_findings[key] = set()
                continue
            items = check_config(agent, p, kind)
            now = _finding_keys(items)
            new = now - self.known_findings.get(key, set())
            self.known_findings[key] = now
            new_findings = [f for i in items for f in i.findings if f"{i.title}|{f.rule_id}" in new]
            if new_findings:
                v = _decide(new_findings, str(p), "config")
                self._alert(v.action if v.action != "ALLOW" else "WARN", "설정 감시", f"{agent} 설정이 바뀌며 새 위험 발생: {p}", v.findings)

    def tick_ports(self) -> None:
        for i in scan_ports():
            if any(f.rule_id == "N001" for f in i.findings) and i.path not in self.exposed:
                self.exposed.add(i.path)
                self._alert("WARN", "네트워크", i.title, i.findings)

    # ------------------------------------------------------------ 실행

    def start_background(self) -> None:
        import psutil
        self.seen = {(p.pid, p.info.get("create_time") or 0.0) for p in psutil.process_iter(["create_time"])}
        if self.scanner:
            for i in range(2):
                threading.Thread(target=self._av_worker, daemon=True, name=f"ag-av{i}").start()
        if "downloads" in self.sensors and self.scanner:
            self._start_downloads_watch()
        if "ransomware" in self.sensors:
            from .ransomware import RansomwareGuard
            self.rw = RansomwareGuard(self.ransomware_dirs, quiet=self.quiet, canaries=self.canaries,
                                      attribution=self.attribution)
            self.rw.start()
        if self.sysmon:
            self.sysmon.start()
        if "context" in self.sensors:
            threading.Thread(target=self._start_context, daemon=True, name="ag-context").start()

    def _start_context(self) -> None:
        """지침·메모리 파일(AGENTS.md·CLAUDE.md·스킬·git 실행 키) 감시: 시작 시 기준선 비교 후 변경 감시."""
        try:
            from . import context_guard as cg
            if cg.load_baseline().get("files"):
                d = cg.diff_baseline()
                for kind in ("new", "changed"):
                    for p, v in d.get(kind, []):
                        if v.action != "ALLOW":
                            self._alert(v.action, "지침 파일", f"{'새' if kind == 'new' else '바뀐'} 지침 파일: {p}", v.findings)
            cg.baseline()
            self.context = cg.ContextWatcher(on_alert=lambda a, t, f: self._alert(a, "지침 파일", t, f)).start()
        except Exception as e:  # noqa: BLE001  감시 보조 기능 실패가 감시 전체를 멈추지 않게
            self._alert("INFO", "지침 파일", f"지침 파일 감시를 시작하지 못함: {type(e).__name__}", [])

    def stop(self) -> None:
        self._stop.set()
        if self.sysmon:
            self.sysmon.stop()
        if getattr(self, "context", None):
            self.context.stop()
        if self.rw:
            self.rw.stop()
        for o in self._observers:
            o.stop()

    @staticmethod
    def acquire_lock() -> bool:
        """한 번만 실행: monitor.lock의 PID가 살아 있는 AgentGuard면 False."""
        import psutil
        lock = HOME / "monitor.lock"
        try:
            pid, ct = json.loads(lock.read_text(encoding="utf-8"))
            p = psutil.Process(pid)
            if abs(p.create_time() - ct) < 1 and "agentguard" in " ".join(p.cmdline()).lower():
                return False
        except (OSError, ValueError, TypeError, psutil.Error):
            pass
        me = psutil.Process()
        HOME.mkdir(parents=True, exist_ok=True)
        lock.write_text(json.dumps([me.pid, me.create_time()]), encoding="utf-8")
        return True

    def run(self, duration: float | None = None) -> None:
        if not self.acquire_lock():
            print("AgentGuard 감시가 이미 실행 중입니다.")
            return
        self.start_background()
        last = {"p": 0.0, "c": 0.0, "n": 0.0, "r": 0.0}
        start = time.time()
        sig = f"Sigma {len(self.sigma.rules)}개({self.sigma_load_ms}ms)" if self.sigma else "Sigma 꺼짐"
        src = "Sysmon 이벤트 구독" if self.sysmon else f"폴링 0.5초 ({self.sysmon_reason})"
        print(f"AgentGuard 실시간 감시(경보 전용) — 센서 {', '.join(sorted(self.sensors))} | {sig} | 프로세스: {src} | Ctrl+C로 종료")
        try:
            while duration is None or time.time() - start < duration:
                now = time.time()
                if "process" in self.sensors and not self.sysmon and now - last["p"] >= self.cfg["process_interval"]:
                    self.tick_processes(); last["p"] = now
                if "config" in self.sensors and now - last["c"] >= self.cfg["config_interval"]:
                    self.tick_configs(); last["c"] = now
                if "ports" in self.sensors and now - last["n"] >= self.cfg["port_interval"]:
                    self.tick_ports(); last["n"] = now
                if "persistence" in self.sensors and now - last["r"] >= self.cfg["persist_interval"]:
                    self.tick_persistence(); last["r"] = now
                time.sleep(0.1)
        except KeyboardInterrupt:
            print("감시 종료")
        finally:
            self.stop()
            try:
                (HOME / "monitor.lock").unlink()
            except OSError:
                pass
