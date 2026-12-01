"""Request a cooperative stop locally; no PID signals or network changes."""
import argparse
import os
from pathlib import Path

from dashboard import read_recent_events
from process_hint import latest_lifecycle
from stop_control import eligible_instance, open_control_dir, request_stop


def request_from_log(log, control_dir):
    event = latest_lifecycle(read_recent_events(log, limit=2000))
    if not eligible_instance(event):
        raise ValueError('running observer instance could not be verified')
    fd = open_control_dir(control_dir)
    try:
        # A second log read rejects a changed instance between inspection and request.
        current = latest_lifecycle(read_recent_events(log, limit=2000))
        fields = ('pid', 'identity', 'control_token')
        if (not eligible_instance(current)
                or any(current.get(key) != event.get(key) for key in fields)):
            raise ValueError('observer instance changed')
        request_stop(fd, current['control_token'])
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--log', required=True, type=Path)
    parser.add_argument('--control-dir', required=True, type=Path)
    args = parser.parse_args()
    try:
        request_from_log(args.log, args.control_dir)
        print('Stop requested. Check the observer log and process state to confirm. DNS and VPN were not changed.')
    except (OSError, ValueError) as exc:
        parser.exit(1, 'Stop not requested: %s\n' % exc)


if __name__ == '__main__':
    main()
