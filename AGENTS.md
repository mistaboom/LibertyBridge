# LibertyBridge project instructions

These instructions apply to every working session and contributor in this project.

- Build reusable components with clear interfaces. Look for existing systems first and extend them. Avoid one-off code paths for individual boats, people, networks or demonstrations.
- Share identity fields, validation, password handling and account forms across crew, administrators, setup and recovery wherever the rules match. Keep permissions and account lifecycles separate. First and last names are required. Middle names are optional.
- Keep vessel names, service links, agreement wording, network addresses, DNS and plan settings configurable. Use shared settings and versioned migrations. Preserve previous signatures and customized deployments.
- Keep secrets out of source, command lines, URLs, test fixtures, documentation and logs. Use synthetic test identities. Never commit an operational database, password or SSH key.
- Separate the unprivileged web application from privileged network changes. Test changes in isolation before putting the appliance inline. Preserve management access and never silently downgrade TLS.
- Use the shared feedback panel for routine checks and correctable errors. Preserve the current form and keep a working HTML fallback for browsers without JavaScript.
- Test reusable behavior and upgrades. Update the operating guide when workflows change.
