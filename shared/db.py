import os
from motor.motor_asyncio import AsyncIOMotorClient

MONGO_URI = os.getenv("MONGODB_URI", "mongodb://localhost:27017")
DB_NAME = os.getenv("MONGODB_DB", "tiktok_clone")

_client = AsyncIOMotorClient(MONGO_URI)
_db = _client[DB_NAME]

users_coll = _db["users"]
follows_coll = _db["follows"]
