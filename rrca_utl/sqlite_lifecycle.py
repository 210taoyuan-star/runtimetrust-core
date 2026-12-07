"""Explicit SQLite connection ownership; commit or rollback before close."""
import sqlite3
from contextlib import contextmanager

@contextmanager
def managed_db(*args, **kwargs):
    db=sqlite3.connect(*args, **kwargs)
    try:
        with db:
            yield db
    finally:
        db.close()

def configured_db(*args, pragmas=(), **kwargs):
    """Return owned connection; close if configuration raises."""
    db=sqlite3.connect(*args, **kwargs)
    try:
        for statement in pragmas:
            db.execute(statement)
        return db
    except BaseException:
        db.close()
        raise
