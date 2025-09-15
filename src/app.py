from flask import Flask, request

app = Flask(__name__)

@app.route("/hello")
def vulnerable_page():
    # We retrieve the 'name' parameter from the URL query string
    name = request.args.get('name', 'World')

    # The vulnerability: User input is directly reflected in the HTML response
    # without any sanitization or escaping. A malicious user can inject <script> tags.
    return f"<h1>Hello, {name}!</h1>"

if __name__ == "__main__":
    # Run the app on localhost, which our pipeline will target
    app.run(host='0.0.0.0', port=5000)