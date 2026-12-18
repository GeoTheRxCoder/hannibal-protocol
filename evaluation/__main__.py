import sys

from .cli import main

# On Windows, output redirected to a file or pipe uses the ANSI code page (for example
# cp1252). Never let an unencodable character in a log line abort an evaluation run.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(errors="backslashreplace")
    except (AttributeError, ValueError):
        pass

sys.exit(main())
