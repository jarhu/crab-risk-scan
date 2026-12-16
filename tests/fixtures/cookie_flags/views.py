from django.http import HttpResponse
from flask import make_response

PLAIN_HTTP = False


def flagged(token):
    response = make_response("ok")
    response.set_cookie("session", token, secure=False)
    response.set_cookie("session", token, httponly=False)
    response.set_cookie("session", token, secure=False, httponly=False)
    response.set_cookie(
        "session",
        token,
        secure=False,
        httponly=False,
    )
    response.set_cookie("session", token, secure=PLAIN_HTTP)
    HttpResponse("ok").set_cookie("session", token, max_age=60, secure=False, samesite="Lax")
    return response


def controls(token, secure, httponly, debug, config, request, options):
    response = make_response("ok")
    response.set_cookie("session", token, secure=True, httponly=True)
    response.set_cookie("session", token)
    response.set_cookie("session", token, secure=secure, httponly=httponly)
    response.set_cookie("session", token, secure=0)
    response.set_cookie("session", token, samesite=None, secure=True)
    response.delete_cookie("session", secure=False, httponly=False)
    response.set_signed_cookie("session", token, secure=False)
    response.set_cookie("session", token, **options)
    response.set_cookie("session", token, secure=False if debug else True)
    response.set_cookie("session", token, secure=config.get("COOKIE_SECURE", False))
    response.set_cookie("session", token, secure=request.is_secure or False)
    response.set_cookie("session", token, secure=not False)
    return response
