import jwt

claims = jwt.decode(token, key, options={"verify_signature": False})
