import json
from bson import ObjectId
import azure.functions as func
from typing import Optional
from shared.db import users_coll
from shared.auth import decode_token

# helper to convert pymongo doc to json serializable
def doc_to_public_user(doc: dict):
    return {
        "id": str(doc.get("_id")),
        "username": doc.get("username"),
        "display_name": doc.get("display_name"),
        "bio": doc.get("bio"),
        "avatar_url": doc.get("avatar_url"),
        "created_at": doc.get("created_at").isoformat() if doc.get("created_at") else None
    }

def json_response(obj, status_code=200):
    return func.HttpResponse(json.dumps(obj, default=str), status_code=status_code, mimetype="application/json")

def get_bearer_token(req: func.HttpRequest) -> Optional[str]:
    auth = req.headers.get("Authorization") or req.headers.get("authorization")
    if not auth:
        return None
    parts = auth.split()
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1]
    return None

async def get_current_user_from_req(req: func.HttpRequest):
    token = get_bearer_token(req)
    if not token:
        return None
    payload = decode_token(token)
    if not payload:
        return None
    user_id = payload.get("sub")
    if not user_id:
        return None
    user = await users_coll.find_one({"_id": ObjectId(user_id)})
    return user
