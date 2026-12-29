# Injection point scan: UI checklist

The rows of the plan's section 20.I, plus what was looked at by eye in other rows. A box is
ticked only after the row was done in a real browser (Playwright, signed in). Screenshots are in
`reports/screenshots/` (gitignored).

| Row | What was done, what was seen | Screenshot |
| --- | --- | --- |
| [x] UI1 | all 14 switches of the card: changed, saved, reloaded, both ways; `get_recon_settings` agreed each time | (text output of the run) |
| [x] UI2 | numbers: 18 values kept, lowest and highest among them; 12 outside the bounds refused with the limit named; empty gives the default | m3_ui2_highest.png, m3_ui2_refused.png |
| [x] UI3 | body tests switch: amber warning; off in a new project and in `/defaults` | m4_ui3_new.png, m4_ui3_stored.png |
| [x] UI4 | workflow view, section title and partial modal say "Injection Point Scan"; the node is in group 6 with its edges; gear and play work | m2_ui4_workflow.png, m2_ui4_node.png, m2_ui4_partial.png |
| [x] UI5 | partial modal: counts, which tests are on, run disabled without targets | m3_ui5.png, m3_ui5_s2.png |
| [x] UI6 | graph page, node drawer, table row of a lead | m3_ui6_xss_all.png, m3_ui6_xss_drawer.png, m3_ui6_xss_row.png |
| [x] UI7 | evidence with an `<img>` tag stays text: 0 dialogs, 0 requests | m3_ui6_xss_drawer.png, m3_ui6_xss_redzone.png, m3_ui6_xss_board.png |
| [x] UI8 | alert when the owning skills are off | m3_ui8.png |
| [x] UI9 | Priority Board: leads at the bottom, one row for one form | ui9_fixlist.png, ui9_done.png |
| [x] UI10 | 390 px wide, dark and light: no page overflow | m2_ui10_dark.png, m2_ui10_light.png |
| [x] UI11 | the built-in "Read-only analyst" role: no run button; save, partial run and scan start answer 403 | m2_ui11_section.png, m2_ui11_workflow.png |
| [x] UI12 | a Read + Write collaborator can turn body tests off and not on: the switch says why (done on a throwaway second webapp, because sharing is off on the test instance) | m4_ui12_off.png |
| [x] UI13 | the two hints: no login set, and a new project | m3_ui13_new.png, m3_ui13_link.png |
| [x] UI14 | Red Zone tab: both sheets, search, CSV, loading, error, empty, badge gone after a look | m4_ui14_leads.png, m4_ui14_forms.png, m4_ui14_empty_leads.png, m4_ui14_error.png |
| [x] UI15 | parameter table: an unproven lead is not in it; after the agent proved it, one row with proof, method and position | m3_paramMatrix_before.png, m3_paramMatrix_now_x3hw.png |
| [x] UI16 | AI Navigator answers what the scan is and what it sends, each statement with its source | ui16_1.png, ui16_2.png, ui16_3.png |

Also by eye:

- [x] P1: the partial run started from the section button (m2_p1_started.png)
- [x] G9: a field named `a"'{}<img onerror>` is shown as text in the Red Zone, no `img` element, no dialog (m2_redzone_hostile.png)

For UI11 the switch still moves on screen for a read-only role; nothing is saved. Every section of
the form behaves so.
