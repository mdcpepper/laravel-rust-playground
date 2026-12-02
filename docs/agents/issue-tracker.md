# Local Markdown issue tracker

Keep each feature in `.scratch/<feature-slug>/`.

- Publish the spec as `spec.md`.
- Publish each ticket as `issues/NN-<slug>.md`, numbering from `01`.
- Fetch a ticket by path or by number within its feature.
- Record triage state on a `Status:` line near the top of the ticket.
  Use the labels in `docs/agents/triage-labels.md`.
- Append discussion under `## Comments`.

## Wayfinder

Keep the effort map in `map.md` with sections for Notes, Decisions-so-far,
and Fog. Put each child question in its own numbered ticket under `issues/`.

- Record its `Type:` as `research`, `prototype`, `grilling`, or `task`.
- List dependencies near the top, for example `Blocked by: 01, 02`.
- Pick the lowest-numbered open, unclaimed ticket whose dependencies are all resolved.
- Set `Status: claimed` and save before starting work.
- To finish, append the answer under `## Answer`, set `Status: resolved`,
  and add a short summary and ticket link to Decisions-so-far in `map.md`.
