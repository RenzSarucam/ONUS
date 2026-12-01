"""Compatibility helpers; no task registration or persistence side effects."""
from concurrent.futures import ThreadPoolExecutor as _ThreadPoolExecutor
from contextvars import copy_context
import os
import tempfile
from tasks.base_task import (BaseTask, normalize_finding, update_module_status,
    get_tool_version, build_module_result, scaled_timeout)
import net_guard


def resolve_target_url(domain, timeout=10):
    net_guard.require_transport_scope(domain)
    return net_guard.scoped_target_url(domain)


def mount_retry_adapter(session, total=2, backoff_factor=0.5):
    # Session mounts its pinned adapter itself. Replacing it with the generic
    # upstream retry adapter would remove numeric destination pinning.
    from urllib3.util.retry import Retry
    for adapter in session.adapters.values():
        adapter.max_retries = Retry(total=total, backoff_factor=backoff_factor,
            status_forcelist=[429, 502, 503, 504],
            allowed_methods=['GET', 'HEAD', 'OPTIONS'], raise_on_status=False)
    return session


class ThreadPoolExecutor(_ThreadPoolExecutor):
    def submit(self, fn, /, *args, **kwargs):
        return super().submit(copy_context().run, fn, *args, **kwargs)


def output_path(filename):
    return os.path.join(tempfile.gettempdir(), os.path.basename(filename))
