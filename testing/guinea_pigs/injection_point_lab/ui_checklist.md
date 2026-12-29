# Injection point scan: UI checklist

The rows of the plan's section 20.I, plus what was looked at by eye in other rows. A box is
ticked only after the row was done in a real browser (Playwright, signed in). Screenshots are in
`reports/screenshots/` (gitignored).

| Row | What was done, what was seen | Screenshot |
| --- | --- | --- |
| [x] UI1 | the module switch: changed, saved, page reloaded; `get_recon_settings` agrees | m2_ui4_gear.png |
| [ ] UI2 | numbers: lowest, highest, outside, empty | |
| [ ] UI3 | body tests switch | |
| [x] UI4 | workflow view, section title and partial modal say "Injection Point Scan"; the node is in group 6 with its edges; gear and play work | m2_ui4_workflow.png, m2_ui4_node.png, m2_ui4_partial.png |
| [ ] UI5 | partial modal: counts, which tests are on, run disabled without targets | |
| [ ] UI6 | graph page, node drawer, table row | |
| [ ] UI7 | evidence with an `<img>` tag stays text | |
| [ ] UI8 | alert when the owning skills are off | |
| [ ] UI9 | Priority Board: leads at the bottom, one row for one form | |
| [x] UI10 | 390 px wide, dark and light: no page overflow | m2_ui10_dark.png, m2_ui10_light.png |
| [x] UI11 | the built-in "Read-only analyst" role: no run button; save, partial run and scan start answer 403 | m2_ui11_section.png, m2_ui11_workflow.png |
| [ ] UI12 | an editor cannot turn body tests on | |
| [ ] UI13 | the two hints of section 14 | |
| [ ] UI14 | Red Zone tab | |
| [ ] UI15 | parameter table before and after a confirmed lead | |
| [ ] UI16 | AI Navigator answers | |

Also by eye:

- [x] P1: the partial run started from the section button (m2_p1_started.png)
- [x] G9: a field named `a"'{}<img onerror>` is shown as text in the Red Zone, no `img` element, no dialog (m2_redzone_hostile.png)

For UI11 the switch still moves on screen for a read-only role; nothing is saved. Every section of
the form behaves so.
