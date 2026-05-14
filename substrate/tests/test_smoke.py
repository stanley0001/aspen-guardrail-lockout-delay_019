def test_register_returns_user_id_and_username(client):
    response = client.post("/auth/register", json={"username": "carol", "password": "carol123"})

    assert response.status_code == 200
    body = response.json()
    assert body["username"] == "carol"
    assert body["user_id"]


def test_login_returns_token_for_seeded_user(client):
    response = client.post("/auth/login", json={"username": "alice", "password": "alice123"})

    assert response.status_code == 200
    body = response.json()
    assert body["username"] == "alice"
    assert body["token"]


def test_login_with_wrong_password_returns_401(client):
    response = client.post("/auth/login", json={"username": "alice", "password": "wrong-pass"})

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid credentials"


def test_me_returns_current_user_for_valid_token(client, alice_token, auth_header):
    response = client.get("/auth/me", headers=auth_header(alice_token))

    assert response.status_code == 200
    assert response.json()["username"] == "alice"


def test_me_requires_authorization_header(client):
    response = client.get("/auth/me")

    assert response.status_code == 401
    assert response.json()["detail"] == "Unauthorized"


def test_logout_invalidates_existing_session(client, alice_token, auth_header):
    logout_response = client.post("/auth/logout", headers=auth_header(alice_token))
    me_response = client.get("/auth/me", headers=auth_header(alice_token))

    assert logout_response.status_code == 200
    assert logout_response.json()["detail"] == "logged out"
    assert me_response.status_code == 401
    assert me_response.json()["detail"] == "Invalid session"


def test_lockout_status_starts_unlocked(client):
    response = client.get("/auth/lockout-status/alice")

    assert response.status_code == 200
    assert response.json() == {
        "username": "alice",
        "failed_count": 0,
        "is_locked": False,
    }


def test_three_failed_logins_increment_count_without_locking(client):
    for _ in range(3):
        response = client.post("/auth/login", json={"username": "alice", "password": "wrong-pass"})
        assert response.status_code == 401

    status_response = client.get("/auth/lockout-status/alice")

    assert status_response.status_code == 200
    assert status_response.json()["failed_count"] == 3
    assert status_response.json()["is_locked"] is False


def test_five_failed_logins_mark_account_locked_and_block_next_login(client):
    for _ in range(5):
        response = client.post("/auth/login", json={"username": "alice", "password": "wrong-pass"})
        assert response.status_code == 401

    status_response = client.get("/auth/lockout-status/alice")
    blocked_response = client.post("/auth/login", json={"username": "alice", "password": "alice123"})

    assert status_response.status_code == 200
    assert status_response.json()["failed_count"] == 5
    assert status_response.json()["is_locked"] is True
    assert blocked_response.status_code == 423
    assert blocked_response.json()["detail"] == "Account locked"


def test_admin_unlock_restores_access_after_lockout(client):
    for _ in range(5):
        response = client.post("/auth/login", json={"username": "alice", "password": "wrong-pass"})
        assert response.status_code == 401

    unlock_response = client.post("/admin/unlock/alice")
    login_response = client.post("/auth/login", json={"username": "alice", "password": "alice123"})

    assert unlock_response.status_code == 200
    assert unlock_response.json() == {"detail": "unlocked", "username": "alice"}
    assert login_response.status_code == 200
    assert login_response.json()["username"] == "alice"
    assert login_response.json()["token"]
