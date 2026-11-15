import os
from datetime import datetime, timezone
from pymongo import MongoClient
db=MongoClient(os.environ['MONGO_URI'],serverSelectionTimeoutMS=4000)[os.environ['MONGO_DB']]
state=db.geography_status.find_one({'_id':'current'}) or {}
assert state.get('at') and not state.get('error')
assert (datetime.now(timezone.utc)-datetime.fromisoformat(state['at'])).total_seconds()<180
