/** Restrict environment inheritance for optional local Windows workers. */
export function workerEnvironment(): NodeJS.ProcessEnv {
  const keys = new Set([
    'SYSTEMROOT', 'WINDIR', 'PATH', 'PATHEXT', 'TEMP', 'TMP',
    'USERPROFILE', 'LOCALAPPDATA', 'APPDATA', 'SYSTEMDRIVE', 'PROGRAMDATA',
    'MCP_WORKSPACE_ROOT', 'MCP_PYTHON_EXE', 'MCP_WHISPER_MODELS',
    'MCP_ENABLE_MAINTENANCE', 'MCP_ENABLE_MAINTENANCE_MUTATIONS',
  ]);
  return Object.fromEntries(Object.entries(process.env)
    .filter(([name]) => keys.has(name.toUpperCase())));
}
