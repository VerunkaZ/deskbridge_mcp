# Tool access and permissions

The [DeskBridge diagram](mcp-tool-inventory.svg) shows the server-enforced default and the opt-in local profile. It is not a screenshot or proof of a particular agent's permissions.

For a synthetic Notion demo, leave the server on the default read-only profile. In the test agent, enable only `list_files` and `read_text_file` and require manual approval. Verify the tool call and expected file contents. The expanded workspace profile is not intended for a tunnel.

When documenting a real setup, capture only the tool controls in a test workspace, and redact accounts, endpoints, secrets, private paths and customer information. Link the redacted image with a relative path. No workflow is needed to display it.
