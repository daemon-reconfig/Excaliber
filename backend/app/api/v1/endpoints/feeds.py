from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.core.database import get_db
from app.core.security import get_current_user
from app.models.user import User
from app.models.feed import ThreatFeed
from app.schemas.feed import FeedCreate, FeedUpdate, FeedResponse

router = APIRouter(prefix="/feeds", tags=["Threat Feeds"])


@router.post("/", response_model=FeedResponse, status_code=201)
async def create_feed(
    feed_in: FeedCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    feed = ThreatFeed(**feed_in.model_dump())
    db.add(feed)
    await db.flush()
    await db.refresh(feed)
    return feed


@router.get("/", response_model=list[FeedResponse])
async def list_feeds(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(ThreatFeed).order_by(ThreatFeed.name))
    return result.scalars().all()


@router.get("/{feed_id}", response_model=FeedResponse)
async def get_feed(
    feed_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(ThreatFeed).where(ThreatFeed.id == feed_id))
    feed = result.scalar_one_or_none()
    if not feed:
        raise HTTPException(status_code=404, detail="Feed not found")
    return feed


@router.patch("/{feed_id}", response_model=FeedResponse)
async def update_feed(
    feed_id: int,
    feed_in: FeedUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(ThreatFeed).where(ThreatFeed.id == feed_id))
    feed = result.scalar_one_or_none()
    if not feed:
        raise HTTPException(status_code=404, detail="Feed not found")

    for field, value in feed_in.model_dump(exclude_unset=True).items():
        setattr(feed, field, value)

    await db.flush()
    await db.refresh(feed)
    return feed


@router.post("/{feed_id}/poll", status_code=202)
async def trigger_feed_poll(
    feed_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(ThreatFeed).where(ThreatFeed.id == feed_id))
    feed = result.scalar_one_or_none()
    if not feed:
        raise HTTPException(status_code=404, detail="Feed not found")

    from app.tasks.feeds import poll_feed
    poll_feed.delay(feed_id)

    return {"message": f"Poll triggered for feed: {feed.name}", "feed_id": feed_id}


@router.delete("/{feed_id}", status_code=204)
async def delete_feed(
    feed_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(ThreatFeed).where(ThreatFeed.id == feed_id))
    feed = result.scalar_one_or_none()
    if not feed:
        raise HTTPException(status_code=404, detail="Feed not found")
    await db.delete(feed)
