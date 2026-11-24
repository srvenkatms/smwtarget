import operator_preview


def test_captured_ui_is_clearly_labelled_and_cannot_submit_credentials_or_commands():
    body = b'<h1>Local operator HMI</h1><input type=password><button onclick="setpoint()">Apply</button><script>fetch("/setpoint")</script>'
    preview = operator_preview.inert_page(body)
    assert "Captured deployed HMI" in preview and "not a live control session" in preview
    assert "<input disabled" in preview and "<button disabled" in preview
    assert "<script" not in preview and "onclick" not in preview and 'fetch("/setpoint")' not in preview
