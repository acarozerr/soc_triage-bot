import pytest

import notifier


@pytest.mark.parametrize("text", ['Evil "ISP" \' $(calc.exe) `whoami` ; & | %PATH%', "$env:USERNAME\nx"])
def test_hostile_text_is_passed_as_argv_or_env_never_in_script(monkeypatch, text):
    calls = []
    monkeypatch.setattr(notifier.subprocess, "run", lambda args, **kw: calls.append((args, kw)))
    notifier.send_macos_notification("T", "S", text)
    notifier.send_windows_notification("T", "S", text)
    (mac_args, _), (win_args, win_kwargs) = calls
    assert mac_args[2] == notifier._MACOS_SCRIPT and mac_args[3:] == ["T", "S", text]
    assert win_args[-1] == notifier._WINDOWS_SCRIPT and text not in " ".join(win_args)
    assert win_kwargs["env"]["SOAR_MESSAGE"] == text
