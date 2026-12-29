# Cybersecurity Research Lab

A collection of beginner-friendly cybersecurity and computer science projects.

## Projects

### NetScope
A Python terminal-based network diagnostics toolkit for learning about DNS, TCP connectivity, and local network information.

See [`netscope/README.md`](netscope/README.md) for setup and usage.

## Testing

From the repository root:

```powershell
py -m pip install -r requirements-dev.txt
cd netscope
py -m pytest -v
```

The automated tests mock network operations. They do not scan external systems or send test traffic to remote hosts.
