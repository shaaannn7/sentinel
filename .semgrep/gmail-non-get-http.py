def unsafe_calls(client, db, store, token_url, revoke_url, form, token):
    # ruleid: sentinel-gmail-non-get-http
    client.post("https://gmail.googleapis.com/gmail/v1/users/me/messages/send", json={})

    # ruleid: sentinel-gmail-non-get-http
    client.delete("https://gmail.googleapis.com/gmail/v1/users/me/messages/m1")

    # ruleid: sentinel-gmail-non-get-http
    client.request("POST", "/gmail/v1/users/me/messages/m1/modify")

    # ok: sentinel-gmail-non-get-http
    client.get("/gmail/v1/users/me/messages")

    # ok: sentinel-gmail-non-get-http
    client.post(token_url, data=form)

    # ok: sentinel-gmail-non-get-http
    client.post(revoke_url, data={"token": token})

    # ok: sentinel-gmail-non-get-http
    db.delete(obj)

    # ok: sentinel-gmail-non-get-http
    store.delete("user@example.com")
