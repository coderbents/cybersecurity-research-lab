# Testing NetScope

Install the development test dependency from the repository root:

```powershell
py -m pip install -r requirements-dev.txt
```

Then run tests from the `netscope` directory:

```powershell
cd netscope
py -m pytest -v
```

The test suite mocks DNS, TCP connections, and local socket operations. It does not contact external hosts.
