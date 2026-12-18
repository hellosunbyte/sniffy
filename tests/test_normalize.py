import pytest

from sniffier import RawRequest, ScanResult
from sniffier.normalize import group_by_api, group_requests, template_path


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/api/users/123", "/api/users/{id}"),
        ("/api/%31%32%33/", "/api/{id}/"),
        ("/files/550e8400-e29b-41d4-a716-446655440000", "/files/{id}"),
        ("/files/abcdef0123456789", "/files/{id}"),
        ("/posts/this-is-a-very-long-human-readable-post-slug", "/posts/{id}"),
        ("/api/users/search", "/api/users/search"),
        ("", "/"),
    ],
)
def test_template(path: str, expected: str) -> None:
    assert template_path(path) == expected


def test_group_merges_params_statuses_and_limits_examples() -> None:
    requests = [
        RawRequest(
            method="GET",
            url=f"https://api.example.com/users/{i}",
            query_params={"page": [str(i)], **({"sort": ["name"]} if i else {})},
            status=200 if i < 3 else 404,
        )
        for i in range(5)
    ]
    (endpoint,) = group_requests(requests)
    assert endpoint.path_template == "/users/{id}"
    assert endpoint.count == 5
    assert endpoint.query_params == {"page": ["0", "1", "2"], "sort": ["name"]}
    assert endpoint.status_codes == [200, 404]
    assert len(endpoint.examples) == 3
    assert len(group_requests(requests + [RawRequest(method="POST", url=requests[0].url)])) == 2


def test_group_keeps_origins_and_failed_requests() -> None:
    (endpoint,) = group_requests(
        [
            RawRequest(method="GET", url="https://a.example/users/1"),
            RawRequest(method="GET", url="https://b.example/users/2"),
        ]
    )
    assert len(endpoint.origins) == 2
    assert endpoint.status_codes == []


def test_examples_validation() -> None:
    with pytest.raises(ValueError):
        group_requests([], 4)


def test_group_by_api_splits_hosts_with_per_origin_counts() -> None:
    requests = [
        RawRequest(method="GET", url="https://b.example/users/1", status=200),
        RawRequest(method="get", url="https://a.example/users/2", status=404),
        RawRequest(
            method="GET", url="https://a.example/users/3?page=1", query_params={"page": ["1"]}
        ),
        RawRequest(method="POST", url="https://a.example/users/4", status=201),
        RawRequest(method="GET", url="https://a.example/about", status=200),
        RawRequest(method="GET", url="https://b.example/users/5", status=500),
        RawRequest(method="GET", url="http://a.example:8080/users/6"),
    ]
    apis = group_by_api(requests)
    assert [api.origin for api in apis] == [
        "http://a.example:8080",
        "https://a.example",
        "https://b.example",
    ]
    _, a, b = apis
    assert a.request_count == 4 and b.request_count == 2
    assert [(e.path_template, e.method) for e in a.endpoints] == [
        ("/about", "GET"),
        ("/users/{id}", "GET"),
        ("/users/{id}", "POST"),
    ]
    users = a.endpoints[1]
    assert (users.count, users.status_codes, users.query_params) == (2, [404], ["page"])
    (b_users,) = b.endpoints
    assert (b_users.count, b_users.status_codes, b_users.query_params) == (2, [200, 500], [])
    (merged,) = [
        e for e in group_requests(requests) if e.method == "GET" and "users" in e.path_template
    ]
    assert merged.count == 5


def test_group_by_api_empty_and_scan_result_property() -> None:
    assert group_by_api([]) == []
    raw = [RawRequest(method="GET", url="https://api.example/v1/items/9", status=200)]
    result = ScanResult(url="https://example.com", raw=raw, endpoints=group_requests(raw))
    (api,) = result.apis
    assert api.origin == "https://api.example"
    assert api.endpoints[0].path_template == "/v1/items/{id}"
    assert ScanResult.model_validate_json(result.model_dump_json()) == result
    assert "apis" not in result.model_dump()
