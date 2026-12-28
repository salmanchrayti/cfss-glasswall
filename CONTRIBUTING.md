# Contributing

- Read `AGENTS.md` and `docs/SECURITY-MODEL.md` before changing isolation code.
- Preserve strict defaults and fail closed when a requested capability is absent.
- Add regression tests for policy and path-handling changes.
- Keep Win32 code in `cfss-runner`; keep `cfss-core` platform independent.
- Run formatting, workspace tests, Clippy, and release builds before submitting.
- Never label a control as enforced without Windows integration evidence.
