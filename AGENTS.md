# Repository instructions

These rules supplement the user's coding guidelines and apply to future work in this repository.

- Maintain the root README.md as a living record of Metropolis additions and changes to ARTEX. Separate modifications of existing ARTEX functionality from entirely new additions. Preserve the original upstream README in README.ARTEX.md. Record actual test results and unfinished work without implying complete IT/OT capability or compliance.
- Before choosing or implementing bounded/reduced capabilities relative to a request, explicitly tell the user what is restricted or omitted, the reason, numerical limits, and whether the restriction is inherited from ARTEX or newly introduced. This applies equally to reusing, integrating and copying upstream capabilities. Direct disclosure is mandatory; a README entry alone is insufficient. Repeat implemented limits in the completion report and README. Disclosure does not itself require a permission question.

- README.md is public-facing: keep it short, concise and focused on functionality differences for readers familiar with ARTEX. Do not include maintenance rules, internal agent instructions, local credentials or private runtime links. Keep maintenance instructions here.
- Use separate README tables for changes to existing ARTEX and entirely new additions. Show only the extension/addition/change, its added capabilities, and applicable limits. Do not include reuse columns; ARTEX reuse is the baseline assumption. Mark expanded capabilities, inherited restrictions and newly introduced restrictions distinctly.
- Preserve existing ARTEX capabilities when integrating/reusing code. Do not describe a restricted new interface as full upstream or stock-tool parity. If an existing path remains available, distinguish restrictions on the new path from a regression in the existing capability. Compare against the pinned source, not recollection; distinguish scope-policy CIDR support from scanner target syntax.
- With each change, update the applicable README row and detailed documentation with purpose, actual validation and remaining limits. Keep full technical limits and chronological test history in linked docs rather than expanding the public README into a maintenance log.

- Preserve upstream ARTEX behavior by default. Metropolis restrictions on existing functionality must require explicit operator opt-in, default off, with default/off and enabled regression tests. Distinguish these switches from limits on entirely new functionality in README tables. Do not enable the switches in a deployment without user authorization.

- Do not introduce arbitrary count, length, rate or feature ceilings. Reuse established ARTEX/host constraints where necessary and explain the concrete constraint. Keep README to concise tables for ARTEX changes and new capabilities; label remaining enforced limits explicitly, and list unimplemented integrations as development gaps, not limits.

- Keep capability descriptions and remaining limits in separate README columns. Use the explicit word Limits for enforced restrictions. Do not include statements about removing an earlier Metropolis-only requirement (such as mandatory Nmap profiles) as though they were upstream ARTEX changes.
