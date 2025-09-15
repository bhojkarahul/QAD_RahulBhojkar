import subprocess
import os

# This is a sample file with intentional security vulnerabilities for Bandit to find.
# Do NOT use this code in a production environment.

# --- Command Injection Vulnerability ---
# Bandit will flag this because 'shell=True' is a security risk.
# A malicious user could add commands after a semicolon in the input.
def run_command_insecurely(user_input):
    print(f"Executing command: ls -l {user_input}")
    subprocess.call("ls -l " + user_input, shell=True)

# --- Code Injection (Eval) Vulnerability ---
# Bandit will flag this because eval() can execute arbitrary code.
def eval_insecurely(user_input):
    print(f"Executing eval() on user input: {user_input}")
    eval(user_input)

if __name__ == '__main__':
    # This block is here so the functions can be called if you run the file directly,
    # but the security tools will find the vulnerabilities by just scanning the code.
    print("This script contains intentional vulnerabilities for demonstration purposes.")
    print("Please do not enter any sensitive data.")

    # You can uncomment these lines to test the functions manually
    # try:
    #     user_input_command = input("Enter a filename to list: ")
    #     run_command_insecurely(user_input_command)
    # except Exception as e:
    #     print(f"An error occurred: {e}")

    # try:
    #     user_input_eval = input("Enter a Python expression to evaluate: ")
    #     eval_insecurely(user_input_eval)
    # except Exception as e:
    #     print(f"An error occurred: {e}")