# Contributing

Describe the observed behavior, platform, shell and reproduction steps. Use loopback or documentation addresses in examples. Include synthetic input when a change affects correlation or report rendering. Keep captured traffic, infrastructure details and local configurations out of submissions.

Run `python -m unittest discover -s tests -v` and `python -m compileall -q core server tests scripts`. For shell changes run `bash -n server/linux/linux.sh` and `shellcheck server/linux/linux.sh`. For PowerShell changes run PSScriptAnalyzer and check Windows PowerShell 5.1 parsing.

Document any change to a public command, configuration field or output format in both READMEs.
