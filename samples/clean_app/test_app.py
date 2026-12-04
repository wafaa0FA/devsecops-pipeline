from app import load_config, load_profile


def test_config_loads():
    assert load_config("a: 1") == {"a": 1}


def test_profile_loads():
    assert load_profile('{"x": 2}') == {"x": 2}
