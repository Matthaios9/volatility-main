

Readme new · MD
# Volatility 3: The Volatile Memory Extraction Framework
 
## In plain terms
 
When a computer runs, its memory (RAM) holds a live snapshot of everything
happening on it — running programs, open connections, even things malware
tries to hide. Volatility reads a saved copy of that memory (a "memory
dump") and pulls out useful information from it — running processes,
network connections, loaded files, and signs of tampering or malware. It's
a tool used in incident response and malware investigations to answer
"what was actually happening on this machine?"
 
## For developers / analysts
 
Volatility 3 is a full rewrite of the original Volatility framework,
released in 2019 to address performance and technical debt from the
original 10-year-old codebase. Analysis is performed entirely independent
of the system being investigated, using nothing but the memory image
itself.
 
## Requirements
 
- Python 3.8 or later
**Windows note:** if you're on a very recent Python version (3.13+),
some optional dependencies (`pillow`, `yara-python`) may not have
prebuilt Windows wheels yet and will fail to install without Microsoft's
C++ Build Tools. If you hit this, the simplest fix is installing
Python 3.12 alongside your existing version and creating your virtual
environment with that instead:
 
```shell
py -3.12 -m venv venv
```
 
## Installing
 
Use a virtual environment to keep dependencies separate from your system:
 
```shell
python -m venv venv
# Windows:
venv\Scripts\activate
# macOS/Linux:
source venv/bin/activate
 
pip install -e ".[full]"
```
 
## Quick Start
 
See available options:
 
```shell
vol -h
```
 
Get information on a memory sample (confirms Volatility supports it):
 
```shell
vol -f /path/to/sample.vmem windows.info
```
 
Run any other plugin — the `-f` flag isn't strictly required for all of
them, and some plugins accept additional options:
 
```shell
vol -f /path/to/sample.vmem <plugin_name>
```
 
Run `vol <plugin> -h` for help on a specific plugin.
 
**First run note:** the first time you use a new symbol file, Volatility
needs to update its cache — this can take a little while depending on how
many symbol files are involved, but only happens once per symbol file. It
can be safely interrupted and will resume next run.
 
## License
 
Volatility Software License (VSL) v1.0 — see [LICENSE](./LICENSE).
 
