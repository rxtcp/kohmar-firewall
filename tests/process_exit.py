import os
import select


def wait_for_process_exit(pid, timeout=4):
    try:
        descriptor = os.pidfd_open(pid)
    except ProcessLookupError:
        return
    try:
        poll = select.poll()
        poll.register(descriptor, select.POLLIN)
        if not poll.poll(timeout * 1000):
            raise TimeoutError(f"Process {pid} did not exit within {timeout} seconds")
    finally:
        os.close(descriptor)
