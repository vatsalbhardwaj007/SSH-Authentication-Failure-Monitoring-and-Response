# SSH-Authentication-Failure-Monitoring-and-Response
A cybersecurity lab project that analyzes SSH logs to detect repeated authentication failures, documents the incident timeline, and verifies that a defensive control restricts suspicious sources while legitimate users can still sign in.

## Try the analyzer

From the repository root, run the following with Python 3.11 or later.

```sh
python analyze_ssh.py sample-auth.log
python -m unittest -v
```

The synthetic sample contains six failures. Five came from 192.0.2.10 within 80 seconds and trigger one alert. The other client mistyped a credential once and then signed in.

To analyze another export, pass its path in place of `sample-auth.log`. Use timezone-qualified ISO timestamps, for example the output of `journalctl -u ssh -o short-iso --no-pager` on Ubuntu. The analyzer reads OpenSSH password and public-key failures, sorts them by time, and counts them per IP address across accounts. Adjust the inclusive sliding window with `--threshold 5 --minutes 2`. Shared addresses can group unrelated users, and low-frequency failures can fall below the threshold.

## Reproduce the live exercise

The **Verify SSH detection and response** GitHub Actions workflow runs the tests and live exercise on Ubuntu. Open the workflow run and download **ssh-lab-evidence** for the timestamped server log, alert timeline, firewall counters, and verification results. The server log uses UTC capture timestamps.

On a disposable Ubuntu lab with OpenSSH server and client, Python 3.11+, iproute2 and iptables installed, run `sudo bash lab/run.sh`. The script starts OpenSSH on loopback in a temporary network namespace, verifies both clients with a temporary authorized key, and presents a single unrecognized key five times from one test address. After the analyzer flags that address, the script restricts its SSH traffic inside the namespace. It checks that the same valid key now fails from the restricted source, the rule counter increases, and the independent client can still sign in. It removes the namespace and temporary keys on exit and saves evidence in an `evidence.*` folder.
