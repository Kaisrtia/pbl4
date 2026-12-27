"""Play a timed, fictional endpoint trace through the NDJSON worker protocol."""
import json
import signal
import sys
from threading import Event


def replay(request, emit, wait):
    params = request["parameters"]
    scenario = request["scenario"]
    if scenario != "S5":
        raise ValueError("Unsupported fixture")
    measurements = {"source": "fixture"}
    count = 0
    emit("ready", scenario=scenario)
    emit("progress", stage="Bắt đầu bản ghi mẫu", sample="ARP_MATCH")
    for second in range(1, params["duration_sec"] + 1):
        if wait(1):
            return "INCONCLUSIVE", "Đã dừng phát lại.", measurements
        if params["observe"] and (second - 1) % params["interval_sec"] == 0:
            count += 1
            emit("progress", stage="Mẫu ARP", elapsed_sec=second, peer_binding="MISMATCH")
    measurements.update(observed_samples=count, final_client_cache="MATCH", final_target_cache="MATCH")
    emit("progress", stage="Kết thúc bản ghi ARP", client_cache="MATCH", target_cache="MATCH")
    return "OBSERVED", "Hai bảng ARP trong bản ghi mẫu đã trở về ban đầu.", measurements


def main():
    stopped = Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stopped.set())
    request = json.load(sys.stdin)
    if request["scenario"] != "S5" or request["schema_version"] != "1.0":
        raise ValueError("Unsupported fixture")
    def emit(kind, **fields):
        print(json.dumps({"run_id": request["run_id"], "type": kind, **fields}), flush=True)
    outcome, summary, measurements = replay(request, emit, stopped.wait)
    emit("result", result={"outcome": outcome, "summary": summary,
                           "measurements": measurements, "cleanup_pending": False})


if __name__ == "__main__":
    main()
