"""Run FS1-R8 against two pinned SSH hosts plus the local witness."""
import sys
from ssh_frame_control import main
from check_frame_discovery import scenario

if __name__ == '__main__':
    if not __debug__ or len(sys.argv) != 6:
        raise SystemExit('kit.zip user@hostA pinA user@hostB pinB')
    main(scenario, 'check_frame_discovery.py')
