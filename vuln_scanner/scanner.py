import socket
import requests

def scan_ports(target, ports):
    open_ports = []

    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)

            result = sock.connect_ex((target, port))
            if result == 0:
                open_ports.append(port)

            sock.close()
        except:
            pass

    return open_ports


def get_service_banner(target, port):
    try:
        sock = socket.socket()
        sock.settimeout(2)
        sock.connect((target, port))

        try:
            sock.send(b"HEAD / HTTP/1.1\r\nHost: test\r\n\r\n")
        except:
            pass

        banner = sock.recv(1024).decode(errors="ignore").strip()
        return banner if banner else "Unknown Service"

    except:
        return "Unknown Service"


def check_vulnerabilities(banner):
    vulnerabilities = []
    b = banner.lower()

    if "apache/2.2" in b:
        vulnerabilities.append("Outdated Apache version (2.2)")

    if "openssh_5" in b:
        vulnerabilities.append("Old OpenSSH version (5.x)")

    if "iis/6.0" in b:
        vulnerabilities.append("Outdated IIS 6.0")

    if banner == "Unknown Service":
        vulnerabilities.append("Service not identifiable")

    return vulnerabilities


def check_web_headers(url):
    try:
        response = requests.get(url, timeout=5)
        headers = response.headers

        issues = []

        if "X-Frame-Options" not in headers:
            issues.append("Missing X-Frame-Options")

        if "Content-Security-Policy" not in headers:
            issues.append("Missing Content-Security-Policy")

        if "Strict-Transport-Security" not in headers:
            issues.append("Missing HSTS")

        return issues

    except:
        return ["Unable to connect"]