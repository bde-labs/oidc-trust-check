import sys

from oidc_trust_check.cli import main

sys.exit(main(sys.argv[1:], sys.stdin.buffer, sys.stdout, sys.stderr))
