def log_examples(logger, console, creds, refresh_token, access_token, code_verifier):
    # ruleid: sentinel-gmail-secret-logging
    logger.info("Connected with %s", refresh_token)

    # ruleid: sentinel-gmail-secret-logging
    logger.debug(f"Token payload {creds.access_token}")

    # ruleid: sentinel-gmail-secret-logging
    console.print(f"Verifier={code_verifier}")

    # ok: sentinel-gmail-secret-logging
    logger.info("Stored token %s", mask_secret(creds.refresh_token))

    # ok: sentinel-gmail-secret-logging
    console.print("Disconnected account cleanly")
