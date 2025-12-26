#!/usr/bin/env python3
"""
Database initialization script for CyberDefender Nepal.
Creates the database tables and a default admin user.
"""

import asyncio
import sys
from pathlib import Path

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from sqlalchemy import select
import bcrypt
from loguru import logger

from config.settings import get_settings
from database.connection import engine, async_session_maker, init_db
from database.models import User, UserRole

settings = get_settings()


def hash_password(password: str) -> str:
    """Hash a password using bcrypt."""
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')


async def create_default_admin():
    """Create a default admin user if one doesn't exist."""
    async with async_session_maker() as session:
        # Check if any admin exists
        result = await session.execute(
            select(User).where(User.role.in_([UserRole.ADMIN, UserRole.SUPER_ADMIN]))
        )
        existing_admin = result.scalar_one_or_none()

        if existing_admin:
            logger.info(f"Admin user already exists: {existing_admin.username}")
            return

        # Create default admin user
        default_password = "Admin@123"  # Should be changed on first login
        hashed_password = hash_password(default_password)

        admin_user = User(
            username="admin",
            email="admin@cyberdefender.gov.np",
            hashed_password=hashed_password,
            full_name="System Administrator",
            role=UserRole.SUPER_ADMIN,
            department="IT Security",
            is_active=True
        )

        session.add(admin_user)
        await session.commit()

        logger.info("=" * 50)
        logger.info("Default admin user created:")
        logger.info(f"  Username: admin")
        logger.info(f"  Password: {default_password}")
        logger.info("  IMPORTANT: Change this password immediately!")
        logger.info("=" * 50)


async def main():
    """Initialize the database."""
    logger.info("Initializing CyberDefender Nepal database...")

    try:
        # Create all tables
        await init_db()
        logger.info("Database tables created successfully")

        # Create default admin
        await create_default_admin()

        logger.info("Database initialization complete!")

    except Exception as e:
        logger.error(f"Database initialization failed: {e}")
        raise
    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
