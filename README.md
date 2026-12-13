xsscrapy
========

A Scrapy-based web application checker for reflected XSS and database error messages. It sends test inputs to pages, URL parameters, forms, and selected headers; it does not execute JavaScript or test blind SQL injection.

**Authorization:** only scan systems that you own or have explicit permission to test. The tool accepts HTTP(S) domain names, IPv4 addresses, IPv6 addresses, and loopback addresses.

## Install on Windows / Python 3.14

Open PowerShell in the repository directory:

```powershell
cd "C:\path\to\xsscrapy"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python .\xsscrapy.py --help
```

If PowerShell prevents environment activation, either allow it for the current terminal with `Set-ExecutionPolicy -Scope Process Bypass`, or call the venv interpreter directly as `.\.venv\Scripts\python.exe`.

## Run a scan

Start a local web application first. For example, with PHP installed, serve the included test pages in a separate PowerShell window:

```powershell
cd "C:\path\to\xsscrapy"
php -S 127.0.0.1:8080 -t tests
```

In the repository window, activate the environment and scan an authorized target:

```powershell
python .\xsscrapy.py -u "https://example.com/"
```

To scan a text file containing one authorized URL or hostname per line:

```powershell
python .\xsscrapy.py -i "C:\Users\you\authorized-subdomains.txt"
```

Bare hostnames are treated as HTTPS URLs. Blank lines and lines beginning with `#` are ignored. Duplicate targets are scanned once. Each target is scanned in a separate process, and reports are created only for targets that produce findings.

Other supported options:

```powershell
# Login form (prompts for the password if -p is omitted)
python .\xsscrapy.py -u "https://example.com/login" -l "username"

# HTTP Basic Auth
python .\xsscrapy.py -u "https://example.com/" -l "username" --basic

# Supply a cookie
python .\xsscrapy.py -u "https://example.com/" --cookie "SessionID=value"

# Request rate per minute (0 disables throttling; throttled requests run one at a time)
python .\xsscrapy.py -u "https://example.com/" -c 4 -r 60

# Apply the same credentials and limits to every target in a file
python .\xsscrapy.py -i "C:\Users\you\authorized-subdomains.txt" -l "username" -p "password" -r 60
```

Findings are written to a file named for the target host, such as `example.com.txt`, in the current working directory. Results are indications for manual verification, not proof of exploitability.

## Tests

Run the Python unit tests with:

```powershell
python -m unittest discover -s tests
```

FAQ
-------

* The scanner tests for reflected XSS indicators and newly introduced SQL error messages. It does not execute browser JavaScript or test blind SQL injection.
* The crawler follows links and form actions within the target domain. Only HTTP(S) URLs are accepted.

License
-------

Copyright (c) 2014, Dan McInerney
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:
* Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
* Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
* Neither the name of Dan McInerney nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL <COPYRIGHT HOLDER> BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
