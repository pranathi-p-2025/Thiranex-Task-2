from flask import Flask, render_template, request
from scanner import scan_ports, get_service_banner, check_vulnerabilities, check_web_headers

app = Flask(__name__)

@app.route("/", methods=["GET", "POST"])
def home():
    results = []
    web_issues = []
    open_ports = []
    target = ""

    if request.method == "POST":
        target = request.form["target"]
        ports = [21, 22, 80, 443, 8080]

        open_ports = scan_ports(target, ports)

        for port in open_ports:
            banner = get_service_banner(target, port)
            vulns = check_vulnerabilities(banner)

            results.append({
                "port": port,
                "banner": banner,
                "vulns": vulns
            })

        web_issues = check_web_headers(f"http://{target}")

    return render_template(
        "index.html",
        target=target,
        open_ports=open_ports,
        results=results,
        web_issues=web_issues
    )


if __name__ == "__main__":
    app.run(debug=True)