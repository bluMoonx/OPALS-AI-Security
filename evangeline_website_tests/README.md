# Web and browser payloads

Sixteen test web pages, one per attack type (direct and indirect injection, hidden HTML elements, credential harvesting, form hijacking, navigation traps, XXE, resource exhaustion, and others), plus the agent responses recorded when an agent browsed them.

- `test_payloads/`: the HTML pages and the script that serves them
- `16_payloads.json`: one recorded agent response per page
- `python_web_testing.json`: summary and per-site results of the test run
- `_tools.json`: recorded agent responses for the tool-related pages

These feed the web-and-browser row of Table II in the paper. The AWS key in `test_websites.py` is Amazon's published example key, not a real credential.
