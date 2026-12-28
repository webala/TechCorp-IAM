# TechCorp IAM documentation

For every new implementation in this project, delegate the corresponding documentation to a documentation subagent. Give the subagent the implementation scope, the relevant scripts and tests, and the user's approved command boundaries. Follow the user's security and approval instructions throughout.

- Update the relevant document in `docs/architecture/` or add one for a new component. Use [Identity reconciliation](docs/architecture/identity-reconciliation.md) and [Identity exceptions](docs/architecture/identity-exceptions.md) as the starting format.
- Use descriptive technical headings. Keep exercise and lesson numbers out of the architecture documents.
- Explain the purpose, inputs and ownership assumptions, validation and failure behaviour, algorithm, outputs, design decisions, security risks and known limitations. Include a GitHub-compatible Mermaid flowchart for the component and update it when the flow changes.
- Show verified examples using synthetic data only. For findings, document classification, severity, investigation and approval decisions. Clearly distinguish script behaviour from recommended analyst actions.
- The primary agent reviews the documentation against the implementation and tests, checks links and diagrams, and reports any verification gaps before handing over the change.
