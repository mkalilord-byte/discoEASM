from datetime import datetime

from sqlalchemy import Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from .database import Base


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(150), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)


class Target(Base):
    __tablename__ = "targets"

    id = Column(Integer, primary_key=True, index=True)
    address = Column(String(255), nullable=False)
    ports = Column(String(255), nullable=False, default="80,443")
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    scans = relationship("ScanResult", back_populates="target", cascade="all, delete-orphan")


class ScanResult(Base):
    __tablename__ = "scan_results"

    id = Column(Integer, primary_key=True, index=True)
    target_id = Column(Integer, ForeignKey("targets.id"), nullable=False, index=True)
    status = Column(String(50), nullable=False, default="pending")
    tls_info_json = Column(Text, nullable=True)
    http_headers_json = Column(Text, nullable=True)
    summary_stats_json = Column(Text, nullable=True)
    scanned_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    target = relationship("Target", back_populates="scans")
