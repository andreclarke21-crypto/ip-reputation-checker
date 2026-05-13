# IP Reputation Checker

A beginner-friendly Python CLI tool that checks an IP address against the [AbuseIPDB](https://www.abuseipdb.com) database and displays a clean terminal report.

## What it shows

- Abuse confidence score (0–100) with a colour-coded risk level
- Country of origin
- ISP / hosting provider
- Total number of abuse reports on record
- Whether the IP is whitelisted

## Requirements

- Python 3.8 or higher
- A free AbuseIPDB account (free tier = 1,000 checks per day)

## Setup

**1. Clone or download this project**

**2. Install dependencies**
```bash
pip install -r requirements.txt
```

**3. Get a free API key**

Create an account at https://www.abuseipdb.com/account/api and copy your key.

**4. Create your `.env` file**
```bash
copy .env.example .env
```
Open `.env` and replace `your_api_key_here` with your real key.

## Usage

Pass an IP address as an argument:
```bash
python ip_checker.py 118.25.6.39
```

Or run without arguments and type the IP when prompted:
```bash
python ip_checker.py
```

## Example output

```
Querying AbuseIPDB for 118.25.6.39 ...

==============================================================
  IP Reputation Report: 118.25.6.39
==============================================================
  Abuse Confidence Score    : 100%  [HIGH RISK]
  Country                   : CN
  ISP                       : Tencent Cloud Computing
  Total Reports             : 743
  Whitelisted               : No
==============================================================
```

## Risk levels

| Score | Level |
|-------|-------|
| 0–24  | Low risk (green) |
| 25–74 | Medium risk (yellow) |
| 75–100 | High risk (red) |
