"""Local subprocess facade: finite capture and observable swallowed failures."""
import subprocess as _subprocess
import tempfile
from contextvars import ContextVar
from subprocess import PIPE, DEVNULL, STDOUT, TimeoutExpired, CalledProcessError
MAX_OUTPUT_BYTES = 16 * 1024 * 1024
_records = ContextVar('original_tool_records', default=None)


def _record(args):
    item = {'tool': str(args[0]), 'status': 'running'}
    if _records.get() is not None:
        _records.get().append(item)
    return item


def _read_capture(stream, record):
    stream.seek(0, 2)
    if stream.tell() > MAX_OUTPUT_BYTES:
        record.update(status='failed', error='Tool output exceeded capture limit')
    stream.seek(0)
    return stream.read(MAX_OUTPUT_BYTES)


def run(args, *a, **kw):
    record = _record(args)
    if kw.pop('start_new_session', False):
        raise ValueError('Tools must inherit the supervised process group')
    capture = kw.pop('capture_output', False)
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        if capture:
            kw.update(stdout=stdout, stderr=stderr)
        try:
            result = _subprocess.run(args, *a, **kw)
            record.update(status='success' if result.returncode == 0 else 'failed', returncode=result.returncode)
            if capture:
                result.stdout = _read_capture(stdout, record)
                result.stderr = _read_capture(stderr, record)
            return result
        except Exception as exc:
            record.update(status='timeout' if isinstance(exc, TimeoutExpired) else 'failed', error=str(exc))
            raise


class Popen(_subprocess.Popen):
    def __init__(self, args, *a, **kw):
        self._record = _record(args)
        self._managed_daemon = '-daemon' in args
        self._daemon_ready = False
        self._daemon_stopping = False
        self._captures = {}
        if kw.pop('start_new_session', False):
            raise ValueError('Tools must inherit the supervised process group')
        for name in ('stdout', 'stderr'):
            if kw.get(name) == PIPE:
                self._captures[name] = tempfile.TemporaryFile()
                kw[name] = self._captures[name]
        try:
            super().__init__(args, *a, **kw)
        except Exception as exc:
            self._record.update(status='failed', error=str(exc))
            for stream in self._captures.values():
                stream.close()
            raise

    def mark_daemon_ready(self):
        self._daemon_ready = True
        self._record['ready'] = True

    def mark_daemon_stopping(self):
        self._daemon_stopping = self.poll() is None

    def _finish_record(self, result):
        if self._record['status'] != 'timeout':
            if self._managed_daemon:
                ok = self._daemon_ready and self._daemon_stopping and result in (0, -15, -9)
            else:
                ok = result == 0
            self._record.update(status='success' if ok else 'failed', returncode=result)

    def wait(self, *args, **kwargs):
        result = super().wait(*args, **kwargs)
        self._finish_record(result)
        return result

    def communicate(self, *a, **kw):
        try:
            result = super().communicate(*a, **kw)
            self._finish_record(self.returncode)
            values = list(result)
            for index, name in enumerate(('stdout', 'stderr')):
                if name in self._captures:
                    values[index] = _read_capture(self._captures[name], self._record)
                    self._captures[name].close()
            self._captures.clear()
            return tuple(values)
        except TimeoutExpired as exc:
            self._record.update(status='timeout', error=str(exc))
            raise
