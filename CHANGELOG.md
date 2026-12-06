# Changelog

## Foundation

See [VERSION](VERSION) for the release number.

- Rebrand the Windows diagnostics, Linux inventory and capture, and offline correlation as NetPulse.
- Validate local configuration, make external IP lookup opt-in, and scope server capture to one explicit peer.
- Add a parallel TCP monitor and offline HTML, JSON and CSV reports with capture-quality and correlation notes.
- Add bilingual documentation, cross-platform CI, and local synthetic tests.

- Require separate authorization for binary capture and experimental UDP echo.
- Bound diagnostic input and connection counts, and reduce sensitive output.
- Add a sharing export with pseudonymized addresses and a restricted field set.
- Pin CI actions to reviewed release commits.
