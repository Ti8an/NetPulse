# Migration

The Windows client and launcher are in [client/windows](../client/windows), the Linux entry point is in [server/linux](../server/linux), and the previous CSV comparison command is available at [compare.py](../compare.py). The report also writes sibling HTML and JSON files.

Both sides of the temporary UDP protocol must use the same release. Set the token interactively in `NETPULSE_ECHO_TOKEN`. Use the legacy token argument only when necessary because command-line arguments can be visible to local process inspection.

Text captures from earlier versions can be analyzed. Capture health remains unverified when a capture has no recorded exit status.
