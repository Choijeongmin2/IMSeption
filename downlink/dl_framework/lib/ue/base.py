class Driver:
    """Minimal interface shared by the Android and iOS testbed drivers."""

    def reset(self, mode="airplane", **kwargs):
        raise NotImplementedError

    def capture_log(self, path):
        raise NotImplementedError

    def stop_log(self, process):
        if process and process.poll() is None:
            process.terminate()
            process.wait(timeout=5)
