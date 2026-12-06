# Migration

The Windows client and launcher are in [client/windows](../client/windows), the Linux entry point is in [server/linux](../server/linux), and the previous CSV comparison command is available at [compare.py](../compare.py). The report also writes sibling HTML and JSON files.

Both sides of the temporary UDP protocol must use the same release. Set the token interactively in `NETPULSE_ECHO_TOKEN`. The positional Linux token argument was removed because it exposed the token in process arguments. Confirm the experiment with `NETPULSE_ALLOW_UDP_ECHO=1` on Linux and `-ConfirmUdpEcho` on Windows.

Text captures from earlier versions can be analyzed. Capture health remains unverified when a capture has no recorded exit status.
