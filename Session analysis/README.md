# TCP & HTTP Analysis Suite

Desktop GUI (Tkinter) for lightweight TCP session reconstruction, basic HTTP/1 parsing, security triage, and
performance metrics from PCAP/PCAPNG files.

## Setup (Windows / PowerShell)

```powershell
python -m pip install -r requirements.txt
```

## Run

```powershell
python -m speed
# or
speed
```

This launches the GUI. Use **File → Open PCAP...** (or pass one):

```powershell
python -m speed path\to\capture.pcapng
```

If you still want the old interactive menu CLI:

```powershell
python -m speed.cli path\to\capture.pcapng
# or (if installed as a package)
speed-cli
```

## Notes

- Focuses on HTTP/1.x over TCP payload reassembly. TLS-encrypted HTTP/2+ is not decoded.
- Metrics are best-effort (pcap-based inference).
- GUI includes extra tabs for HTTP performance summaries, basic HTTP security finding detection (auth/cookies/tokens),
  and graphs (RTT time-series + histogram, throughput, top-session bar charts, and scatter plots).
