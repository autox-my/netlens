<!-- intentgate:begin -->
## IntentGate

End every plan with exactly one fenced `intentgate` block. Each criterion is a checkable outcome, and its footprint lists the repo-relative globs it may touch. Use this shape exactly (2-space indents, `footprint` inside each criterion):

```intentgate
criteria:
  - text: "<a checkable outcome>"
    footprint: ["<repo-relative glob>"]
```

Write your plan (ending in that block) to a file, run `intentgate hook antigravity ratify-question <file>`, and ask that exact question with `ask_question`; choosing `Ratify` writes the intent lock.
<!-- intentgate:end -->

## NetLens Craft & Standards

NetLens exists to deliver **Visibility**, **Performance**, and **Security** for the network it operates—observing connected assets/paths, optimizing network and Wi-Fi performance, and quietly guarding security in the background.

### Before Editing UI or Product Copy
1. Read `PRODUCT.md`, `DESIGN.md`, and `.impeccable/design.json`. Never invent generic SaaS styles, decorative gradients, or un-tokenized surface colors when `--nl-*` tokens in `frontend/src/index.css` apply.
2. Keep all user-facing copy self-hostable and generic (never hardcode personal container IDs such as `CT 109` or `CT 123`).
3. Preserve the read-only `/mcp` boundary (parameterized SQLite reads only, zero shell execution).

### Post-Build Editor Gate (Refuse to Confuse "Done" with "Good")
Before finishing any task:
- **Frontend:** Run `npm run build` in `frontend/` and verify zero TypeScript/Vite errors. Check mobile bottom-nav fit (`grid-cols-7`), `tabular-nums` on dynamic metrics, honest `A`–`F` semantic coloring, and `:focus-visible` states.
- **Backend:** Run `pytest` in `backend/` and verify all tests pass without regressions.
