"""folder.py: a temporary folder for the tests whose clean-up may meet judge.py's log writer, which is still busy for a moment."""
import tempfile
import time


class Folder(tempfile.TemporaryDirectory):
    def __exit__(self, *_exc):
        for _ in range(50):
            try:
                self.cleanup()
                return
            except OSError:
                time.sleep(0.1)
