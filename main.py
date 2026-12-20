import asyncio
import os

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query
from telethon import TelegramClient
from telethon.sessions import StringSession
from telethon.errors import FloodWaitError

load_dotenv()

API_ID = int(os.environ["API_ID"])
API_HASH = os.environ["API_HASH"]
BOT_USERNAME = os.environ["BOT_USERNAME"]
SESSION_STRING = os.environ["SESSION_STRING"]
REPLY_TIMEOUT = float(os.getenv("REPLY_TIMEOUT", "20"))

app = FastAPI(title="Telegram Number API")
client = TelegramClient(StringSession(SESSION_STRING), API_ID, API_HASH)

# One request at a time prevents replies from concurrent requests being mixed up.
request_lock = asyncio.Lock()


@app.on_event("startup")
async def startup():
    await client.start()
    print("Telegram client connected")


@app.on_event("shutdown")
async def shutdown():
    if client.is_connected():
        await client.disconnect()


@app.get("/")
async def get_meaning(
    query: str = Query(..., description="Any integer")
):
    query = query.strip()

    # Accept any integer, with no application-level minimum or maximum.
    try:
        int(query)
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail="Please enter a valid integer"
        )

    bot_query = f"/num {query} by user"

    try:
        async with request_lock:
            bot = await client.get_entity(BOT_USERNAME)

            # Telethon conversation waits for the first response in this chat.
            async with client.conversation(
                bot,
                timeout=REPLY_TIMEOUT,
                exclusive=True
            ) as conv:
                await conv.send_message(bot_query)
                reply = await conv.get_response()

            # Preserve the complete text; turn literal backslash-n into line breaks.
            response_text = (reply.raw_text or "").replace("\\n", "\n")

            return {
                "query": query,
                "bot_query": bot_query,
                "bot_response": response_text,
                "status": "success"
            }

    except asyncio.TimeoutError:
        raise HTTPException(
            status_code=408,
            detail="Telegram bot did not reply before timeout"
        )
    except FloodWaitError as e:
        raise HTTPException(
            status_code=429,
            detail=f"Telegram rate limit. Retry after {e.seconds} seconds"
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/health")
async def health():
    return {"status": "ok"}
