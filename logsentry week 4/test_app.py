"""Checks that the Streamlit page loads and shows results for each built-in sample."""
from streamlit.testing.v1 import AppTest


def run_with_sample(name):
    at = AppTest.from_file("app.py", default_timeout=30).run()
    at.radio[0].set_value("Use a built-in sample").run()
    at.selectbox[0].set_value(name).run()
    return at


def test_page_loads_without_a_file_and_shows_instructions():
    at = AppTest.from_file("app.py", default_timeout=30).run()
    assert not at.exception
    assert "Upload a log file" in at.info[0].value


def test_linux_sample_shows_numbers_and_alerts():
    at = run_with_sample("Linux auth.log sample")
    assert not at.exception
    values = {m.label: m.value for m in at.metric}
    assert values["Failed logins"] == "20"
    assert values["Alerts"] == "3"
    assert values["Flagged IPs"] == "2"


def test_simple_sample_flags_known_ips():
    at = run_with_sample("Simple format sample")
    assert not at.exception
    values = {m.label: m.value for m in at.metric}
    assert values["Alerts"] == "4"


def test_raising_the_threshold_removes_alerts():
    at = run_with_sample("Linux auth.log sample")
    at.slider[0].set_value(20).run()
    assert not at.exception
    values = {m.label: m.value for m in at.metric}
    assert values["Alerts"] == "1"  # only the password spraying rule is still triggered
