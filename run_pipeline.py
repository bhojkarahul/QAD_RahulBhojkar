import subprocess
import json
import argparse
import time
import os

# Define a list to store all discovered vulnerabilities
vulnerability_report = []

def run_command(command_list, description, output_file=None):
    """
    Executes a shell command, captures output, and checks for errors.
    If output_file is provided, it saves the captured output to that file.
    """
    print(f"--- Starting {description} ---")
    try:
        # cwd ensures the command runs in the correct directory.
        # capture_output=True captures stdout and stderr.
        result = subprocess.run(
            command_list,
            check=False,  # Set to False to allow the command to fail without an exception
            text=True,
            capture_output=True,
            cwd=os.getcwd()
        )
        print(f"SUCCESS: {description} completed.")
        
        # We check the return code to determine if the scan found vulnerabilities
        if result.returncode != 0:
            print(f"WARNING: {description} found vulnerabilities.")

        if output_file:
            with open(output_file, 'w') as f:
                # Save the captured stdout to the specified file
                f.write(result.stdout)
            print(f"Report saved to {output_file}")

        return result.returncode == 0

    except subprocess.CalledProcessError as e:
        print(f"ERROR: {description} failed.")
        print(f"  Return Code: {e.returncode}")
        print(f"  Error Output: {e.stderr}")
        return False
    except FileNotFoundError:
        print(f"ERROR: Command not found. Make sure {command_list[0]} is installed and in your PATH.")
        return False

def manage_web_app(action, process=None):
    """
    Starts or stops the sample web application.
    """
    if action == "start":
        print("Starting sample web application...")
        # cwd='src' ensures the subprocess runs from the 'src' directory
        proc = subprocess.Popen(["python", "app.py"], cwd='src')
        time.sleep(5)
        return proc
    elif action == "stop":
        print("Stopping web application...")
        if process:
            process.terminate()
            process.wait()

def run_sast_scan():
    """
    Runs a Static Application Security Test with Bandit.
    """
    # Bandit exits with a non-zero code if it finds vulnerabilities, so we need to
    # capture that output and then parse it.
    command_list = ["bandit", "-r", "src/", "-f", "json", "-o", "reports/bandit-report.json"]
    success = run_command(command_list, "Bandit SAST scan", "reports/bandit-report.json")
    if success:
        with open("reports/bandit-report.json", "r") as f:
            report = json.load(f)
            # A simple example of adding findings to the report list
            for result in report.get("results", []):
                vulnerability_report.append({
                    "tool": "Bandit",
                    "description": result.get("issue_text"),
                    "severity": result.get("issue_severity"),
                    "remediation": "Review the code for potential security flaws."
                })

def run_sca_scan():
    """
    Runs a Software Composition Analysis scan with Snyk.
    """
    command_list = ["snyk", "test", "--file=src/requirements.txt", "--json-file-output=reports/snyk-report.json"]
    success = run_command(command_list, "Snyk SCA scan", "reports/snyk-report.json")
    if success:
        with open("reports/snyk-report.json", "r") as f:
            report = json.load(f)
            # A simple example of adding findings to the report list
            for issue in report.get("vulnerabilities", []):
                vulnerability_report.append({
                    "tool": "Snyk",
                    "description": issue.get("title"),
                    "severity": issue.get("severity"),
                    "remediation": f"Upgrade to version {issue.get('isUpgradable', {}).get('to')}"
                })

def run_dast_scan():
    """
    Runs a Dynamic Application Security Test with OWASP ZAP.
    """
    # Start the web app and store the process object
    proc = manage_web_app("start")

    # Command list for DAST scan
    command_list = ["docker", "run", "--rm", "owasp/zap2docker-stable", "zap-baseline.py", "-t", "http://localhost:5000"]
    # Run the ZAP scan
    success = run_command(command_list, "OWASP ZAP DAST scan", "reports/zap-report.html")

    # Pass the process object to the stop command
    manage_web_app("stop", process=proc)

    if success:
        # Note: Parsing ZAP's HTML report is complex. This is a simplified placeholder.
        vulnerability_report.append({
            "tool": "OWASP ZAP",
            "description": "A DAST scan was performed.",
            "severity": "High",
            "remediation": "Check the zap-report.html file for details."
        })

def generate_final_report():
    """
    Generates a consolidated security report.
    """
    print("\n--- Generating Consolidated Security Report ---")
    if not vulnerability_report:
        print("No vulnerabilities found. The pipeline passed.")
        return

    # Sort vulnerabilities by severity (Critical, High, Medium, Low)
    severity_order = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
    vulnerability_report.sort(key=lambda x: severity_order.get(x['severity'], 0), reverse=True)

    print("Consolidated Vulnerability Report:")
    for i, vulnerability in enumerate(vulnerability_report, 1):
        print(f"\n  Vulnerability {i}:")
        for key, value in vulnerability.items():
            print(f"    {key.title()}: {value}")

    high_or_critical_count = sum(1 for v in vulnerability_report if v['severity'] in ["Critical", "High"])
    pipeline_status = "FAILED" if high_or_critical_count > 0 else "PASSED"

    print("\nFinal Pipeline Status: " + pipeline_status)
    if pipeline_status == "FAILED":
        exit(1)

def main():
    """
    Main execution logic for the pipeline script.
    """
    # Create the reports directory if it doesn't exist
    if not os.path.exists("reports"):
        os.makedirs("reports")

    parser = argparse.ArgumentParser(description="Run the DevSecOps security pipeline.")
    parser.add_argument("--sast", action="store_true", help="Run the SAST scan.")
    parser.add_argument("--sca", action="store_true", help="Run the SCA scan.")
    parser.add_argument("--dast", action="store_true", help="Run the DAST scan.")
    parser.add_argument("--all", action="store_true", help="Run all security scans.")

    args = parser.parse_args()

    if args.sast or args.all:
        run_sast_scan()

    if args.sca or args.all:
        run_sca_scan()

    if args.dast or args.all:
        run_dast_scan()

    generate_final_report()

if __name__ == "__main__":
    main()