from datetime import UTC, datetime, timedelta

from sqlalchemy import (
    Column,
    Float,
    Integer,
    MetaData,
    String,
    Table,
    create_engine,
    delete,
    func,
    select,
)
from sqlalchemy.exc import SQLAlchemyError

from config import settings
from schemas import Event

metadata = MetaData()
events = Table(
    "events",
    metadata,
    *[
        Column(
            name,
            {int: Integer, float: Float}.get(field.annotation, String),
            primary_key=name == "request_id",
            index=name == "timestamp",
            nullable=False,
        )
        for name, field in Event.model_fields.items()
    ],
)


class Store:
    def __init__(self, path):
        self.engine = create_engine(
            "sqlite:///" + path, connect_args={"check_same_thread": False, "timeout": 2}
        )
        self.ready = False
        self.initialize()

    def initialize(self):
        try:
            metadata.create_all(self.engine)
            with self.engine.begin() as db:
                db.execute(delete(events).where(events.c.timestamp < self.cutoff()))
            self.ready = True
        except SQLAlchemyError:
            self.ready = False

    def cutoff(self):
        return (datetime.now(UTC) - timedelta(days=settings.retention)).isoformat()

    def record(self, event):
        if not self.ready:
            self.initialize()
        try:
            with self.engine.begin() as db:
                db.execute(delete(events).where(events.c.timestamp < self.cutoff()))
                db.execute(events.insert(), event.model_dump())
            self.ready = True
        except SQLAlchemyError:
            self.ready = False

    def recent(self, limit):
        with self.engine.connect() as db:
            return (
                db.execute(
                    select(events)
                    .where(events.c.timestamp >= self.cutoff())
                    .order_by(events.c.timestamp.desc())
                    .limit(limit)
                )
                .mappings()
                .all()
            )

    def statistics(self):
        c = events.c
        with self.engine.connect() as db:
            row = db.execute(
                select(
                    func.count(),
                    func.count().filter(c.decision.in_(["allowed", "redacted"])),
                    func.count().filter(c.decision == "blocked"),
                    func.sum(c.redactions),
                    func.avg(c.elapsed_ms),
                ).where(c.timestamp >= self.cutoff())
            ).one()
            return dict(
                total=row[0],
                allowed=row[1],
                blocked=row[2],
                redactions=row[3] or 0,
                average_ms=round(row[4] or 0, 2),
            )


store = Store(settings.database)
