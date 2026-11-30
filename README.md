# Network Traffic Monitor

A Streamlit dashboard for exploring network packets, bandwidth, protocols, upload/download direction, top talkers and unusual traffic patterns. The interface takes visual inspiration from the supplied network-monitoring screenshots: a dark operations console, live KPI cards, time-series graphs, protocol distribution, host rankings and a packet table.

## Features

- **Demo mode** starts immediately with clearly labelled synthetic network traffic, so a hosted preview works without privileged network access.
- **Local live capture** uses Scapy to read packets from a selected network interface.
- Packet metadata: timestamps, source and destination IPs, protocol, frame size, ports and packet summary.
- Protocol grouping for DNS, HTTP, HTTPS/TLS, TCP, UDP, ICMP, ARP and other traffic.
- Upload/download byte totals, packet counts, average frame size and protocol counts.
- Interactive Plotly graphs for traffic over time, protocol mix, top talkers and direction.
- Explainable heuristic alerts for oversized frames, bursts and destination concentration.
- Protocol/direction/IP filters and CSV export. Packet payloads are not retained.

## Run locally

Python 3.10+ is recommended (the deployment Blueprint uses Python 3.11).

```bash
git clone https://github.com/Raj-codecracker/Network-Traffic-Monitor.git
cd Network-Traffic-Monitor
python -m venv .venv
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

Open the local URL printed by Streamlit (normally `http://localhost:8501`). Demo traffic is selected by default.

### Enable live packet capture

1. Install the packet-capture dependency for your operating system: **Npcap** on Windows, or **libpcap** on Linux/macOS.
2. Run the terminal with the required capture permission (Administrator on Windows; the appropriate capture capability/privilege on Linux/macOS).
3. In the sidebar, choose **Live capture**, select a network interface and press **Start**.
4. Press **Stop** when finished.

If capture fails, check the interface name, Scapy installation, Npcap/libpcap and operating-system permissions. On managed hosting, raw packet capture is generally unavailable; use Demo traffic for the public dashboard and run Live capture on a machine you control.

## Deploy to Render

This repository includes `render.yaml` for Render Blueprint deployment.

1. Sign in to Render and choose **New → Blueprint**.
2. Connect the GitHub account that owns `Raj-codecracker/Network-Traffic-Monitor`.
3. Select this repository and deploy the detected `render.yaml` service.
4. When the first build finishes, open the `onrender.com` URL shown by Render.

The hosted dashboard starts in Demo traffic mode. Live Scapy capture is intended for a local machine or a self-managed host with packet-capture permissions.

## Project structure

```text
.
├── app.py                  # Streamlit UI and interactive dashboard
├── analytics.py            # Demo traffic, metrics and anomaly heuristics
├── capture.py              # Scapy capture controller and packet parser
├── requirements.txt
├── requirements-dev.txt
├── render.yaml             # Render Blueprint
├── .streamlit/config.toml  # Dashboard theme and server settings
├── .github/workflows/ci.yml
└── tests/test_analytics.py
```

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

## Notes and limitations

- Demo traffic is generated synthetic data, not measurements from a real network.
- Live capture depends on local hardware, operating-system permissions and packet-capture drivers.
- Protocol identification is based on packet layers and common ports. Encrypted HTTPS payloads are not decrypted.
- The anomaly panel uses simple, transparent heuristics; it is not a trained machine-learning model or a security verdict.
- This project stores packet metadata in the Streamlit session and does not write packet payloads to disk.

## Technology

Python · Scapy · Streamlit · Pandas · Plotly · Socket APIs · psutil
