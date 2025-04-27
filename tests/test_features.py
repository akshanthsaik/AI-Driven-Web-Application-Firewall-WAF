import pytest

from waf_scripts.data_loader import url_to_target
from waf_scripts.features import FEATURE_NAMES, detect_attack_type, extract_features


def test_feature_keys_match_declared_order():
    assert list(extract_features("/index.jsp")) == FEATURE_NAMES


def test_training_and_serving_see_the_same_request():
    # CSIC stores "http://host/path?q HTTP/1.1"; the proxy sees "/path?q". Same features either way.
    csic_url = "http://localhost:8080/tienda1/publico/anadir.jsp?id=2&nombre=Jam%F3n HTTP/1.1"
    proxy_path = "/tienda1/publico/anadir.jsp?id=2&nombre=Jam%F3n"
    assert url_to_target(csic_url) == proxy_path
    assert extract_features(url_to_target(csic_url)) == extract_features(proxy_path)


def test_post_body_is_inspected():
    clean = extract_features("/login", "user=bob&pass=hunter2")
    evil = extract_features("/login", "user=admin'+OR+1%3D1--&pass=x")
    assert clean["has_sql_keywords"] == 0
    assert evil["has_sql_keywords"] == 1
    assert evil["num_params"] == 2


@pytest.mark.parametrize(
    "target,expected",
    [
        ("/item?id=1%27%20UNION%20SELECT%20password%20FROM%20users--", "SQL Injection"),
        ("/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "XSS"),
        ("/download?file=../../../../etc/passwd", "Path Traversal"),
        ("/ping?host=127.0.0.1;cat+/etc/shadow", "Command Injection"),
        ("/item?id=AAAAAAAAAAAAAAAAAAAAAAAA", "Anomalous Request"),
    ],
)
def test_detect_attack_type(target, expected):
    assert detect_attack_type(target) == expected
