"""LLDB callbacks. Framed key events stay on the private debugger pipe."""
import json
import os
import threading
import time
import lldb

_breakpoint = None
_names = None
_pid = 0
_captured = 0
_symbol = "CCCryptorCreate"
_finished = threading.Event()


def emit(kind, **fields):
    fields["type"] = kind
    print("KEYTOOL_EVENT " + json.dumps(fields), flush=True)


def registers(triple):
    arch = triple.split("-")[0]
    if arch in ("arm64", "arm64e", "aarch64"):
        return "arm64", ("x0", "x1", "x2", "x3", "x4")
    if arch in ("x86_64", "x86_64h"):
        return "x86_64", ("rdi", "rsi", "rdx", "rcx", "r8")
    raise RuntimeError("unsupported target architecture: " + arch)


def interrupt_at_deadline(process, deadline, cancel_path):
    while not _finished.wait(0.05):
        if time.time() >= deadline or os.path.exists(cancel_path):
            process.SendAsyncInterrupt()
            return


def install(debugger, expected_exe, deadline, cancel_path, symbol="CCCryptorCreate"):
    global _breakpoint, _names, _pid, _symbol
    target = debugger.GetSelectedTarget()
    process = target.GetProcess()
    stage = "attach"
    try:
        if not process.IsValid() or process.GetState() != lldb.eStateStopped:
            raise RuntimeError("target did not stop after attach")
        _pid = process.GetProcessID()
        if os.path.realpath(str(target.GetExecutable())) != os.path.realpath(expected_exe):
            raise RuntimeError("attached executable does not match selected WeChat")
        if time.time() >= deadline or os.path.exists(cancel_path):
            raise RuntimeError("capture window expired or cancelled during attach")
        stage = "architecture"
        arch, _names = registers(target.GetTriple())
        stage = "breakpoint"
        _symbol = symbol
        _breakpoint = target.BreakpointCreateByName(symbol)
        if not _breakpoint.IsValid():
            raise RuntimeError("cannot create breakpoint for " + symbol)
        # A launch-time attach may stop before dyld loads CommonCrypto.
        # LLDB keeps name breakpoints pending and resolves them on image load.
        pending = _breakpoint.GetNumLocations() == 0
        _breakpoint.SetScriptCallbackFunction(__name__ + ".capture")
        emit("ready", pid=_pid, arch=arch, pending=pending)
        threading.Thread(target=interrupt_at_deadline, args=(process, deadline, cancel_path), daemon=True).start()
    except Exception as exc:
        emit("error", stage=stage, message=str(exc))
        # Abort batch execution. The Go side will reject the incomplete run.
        debugger.HandleCommand("process detach")
        debugger.HandleCommand("quit 1")


def capture(frame, bp_loc, internal_dict):
    global _captured
    try:
        values = [frame.FindRegister(name) for name in _names]
        if not all(v.IsValid() for v in values):
            raise RuntimeError("target registers are unavailable")
        op, alg, options, key, length = [v.GetValueAsUnsigned() for v in values]
        # decrypt, AES, CBC without padding, 32-byte raw key.
        if op != 1 or alg != 0 or options & 3 or length != 32:
            return False
        error = lldb.SBError()
        raw = frame.GetThread().GetProcess().ReadMemory(key, 32, error)
        if error.Fail() or len(raw) != 32:
            raise RuntimeError("incomplete 32-byte key read")
        emit("candidate", pid=_pid, key=bytes(raw).hex())
        _captured += 1
        return False
    except Exception as exc:
        emit("error", stage="capture", message=str(exc))
        return True


def finish(debugger):
    _finished.set()
    target = debugger.GetSelectedTarget()
    process = target.GetProcess()
    if _breakpoint is not None and _breakpoint.IsValid():
        if _breakpoint.GetNumLocations() == 0 and _captured == 0:
            emit("error", stage="breakpoint", message=_symbol + " never resolved during the capture window")
        target.BreakpointDelete(_breakpoint.GetID())
    if not process.IsValid() or process.GetState() in (lldb.eStateExited, lldb.eStateDetached, lldb.eStateInvalid):
        emit("error", stage="detach", message="target exited or detached before capture completed")
        return
    err = process.Detach()
    if err.Fail():
        emit("error", stage="detach", message=str(err))
    else:
        emit("done", pid=_pid)
