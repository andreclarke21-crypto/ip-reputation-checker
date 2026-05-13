"""
IP Reputation Checker
Queries the AbuseIPDB API to report on an IP address's abuse history.

Usage:
    python ip_checker.py 1.2.3.4
    python ip_checker.py          (will prompt for input)
"""

import sys
import os
import ipaddress

import requests
from dotenv import load_dotenv
from colorama import init, Fore, Style

# Initialise colorama so colours work on Windows terminals too
init(autoreset=True)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
MAX_AGE_DAYS = 90   # how far back AbuseIPDB should look for reports


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def load_api_key() -> str:
    """Load the AbuseIPDB API key from the .env file."""
    load_dotenv()
    key = os.getenv("ABUSEIPDB_API_KEY")
    if not key or key == "your_api_key_here":
        print(Fore.RED + "[ERROR] API key not found.")
        print("  1. Copy .env.example to .env")
        print("  2. Replace 'your_api_key_here' with your real key from abuseipdb.com")
        sys.exit(1)
    return key


def get_ip_input() -> str:
    """Return the IP from argv, or ask the user to type one."""
    if len(sys.argv) == 2:
        return sys.argv[1].strip()
    return input("Enter an IP address to check: ").strip()


def validate_ip(ip: str) -> None:
    """Raise SystemExit with a friendly message if the IP is invalid."""
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        print(Fore.RED + f"[ERROR] '{ip}' is not a valid IP address.")
        sys.exit(1)


def risk_label(score: int) -> str:
    """Return a colour-coded risk label based on the abuse confidence score."""
    if score >= 75:
        return Fore.RED + "HIGH RISK" + Style.RESET_ALL
    if score >= 25:
        return Fore.YELLOW + "MEDIUM RISK" + Style.RESET_ALL
    return Fore.GREEN + "LOW RISK" + Style.RESET_ALL


# ---------------------------------------------------------------------------
# API call
# ---------------------------------------------------------------------------

def query_abuseipdb(ip: str, api_key: str) -> dict:
    """
    Call the AbuseIPDB v2 check endpoint and return the 'data' dict.
    Exits on HTTP errors or non-200 responses.
    """
    headers = {
        "Key": api_key,
        "Accept": "application/json",
    }
    params = {
        "ipAddress": ip,
        "maxAgeInDays": MAX_AGE_DAYS,
    }

    try:
        response = requests.get(ABUSEIPDB_URL, headers=headers, params=params, timeout=10)
    except requests.exceptions.ConnectionError:
        print(Fore.RED + "[ERROR] Could not reach AbuseIPDB. Check your internet connection.")
        sys.exit(1)
    except requests.exceptions.Timeout:
        print(Fore.RED + "[ERROR] The request timed out. Try again in a moment.")
        sys.exit(1)

    # AbuseIPDB returns error details in JSON even for 4xx responses
    if response.status_code != 200:
        try:
            errors = response.json().get("errors", [])
            detail = errors[0].get("detail", "Unknown error") if errors else "Unknown error"
        except Exception:
            detail = response.text
        print(Fore.RED + f"[ERROR] API returned {response.status_code}: {detail}")
        sys.exit(1)

    return response.json()["data"]


# ---------------------------------------------------------------------------
# Display
# ---------------------------------------------------------------------------

def display_results(ip: str, data: dict) -> None:
    """Print a formatted summary of the IP reputation data."""
    score       = data.get("abuseConfidenceScore", 0)
    country     = data.get("countryCode") or "N/A"
    isp         = data.get("isp") or "N/A"
    total       = data.get("totalReports", 0)
    whitelisted = data.get("isWhitelisted", False)

    width = 62
    border = "=" * width

    print()
    print(Fore.CYAN + border)
    print(Fore.CYAN + f"  IP Reputation Report: {ip}")
    print(Fore.CYAN + border)

    # Score line gets a risk label appended
    print(f"  {'Abuse Confidence Score':<26}: {score}%  [{risk_label(score)}]")
    print(f"  {'Country':<26}: {country}")
    print(f"  {'ISP':<26}: {isp}")
    print(f"  {'Total Reports':<26}: {total}")
    print(f"  {'Whitelisted':<26}: {'Yes' if whitelisted else 'No'}")

    print(Fore.CYAN + border)
    print()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    api_key = load_api_key()
    ip      = get_ip_input()

    validate_ip(ip)

    print(Fore.CYAN + f"\nQuerying AbuseIPDB for {ip} ...")
    data = query_abuseipdb(ip, api_key)
    display_results(ip, data)


if __name__ == "__main__":
    main()
