from flask import make_response


def sign_in(token):
    response = make_response("signed in")
    response.set_cookie(
        "session",
        token,
        secure=True,
        httponly=True,
    )
    return response
