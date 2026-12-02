import pytest

from endpointer import RawRequest
from endpointer.normalize import group_requests, template_path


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
