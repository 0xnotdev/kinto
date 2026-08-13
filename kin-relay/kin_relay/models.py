"""Pydantic models for the kin-relay service endpoints."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    schema_name: str = Field(alias="schema")
    protocol_version: str
    username: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    public_key: str = Field(pattern=r"^[0-9a-fA-F]{64}$")
    x25519_public_key: str = Field(pattern=r"^[0-9a-fA-F]{64}$")
    endpoint: str
    timestamp: str
    request_id: str = Field(pattern=r"^[0-9a-fA-F]{32}$")
    signature: str = Field(pattern=r"^[0-9a-fA-F]{128}$")


class LookupResponse(BaseModel):
    public_key: str
    x25519_public_key: str
    endpoint: str


class MailboxDeliverRequest(BaseModel):
    sender_username: str
    encrypted_blob: str


class InboxMessage(BaseModel):
    message_id: int
    sender_username: str
    encrypted_blob: str


class InboxResponse(BaseModel):
    messages: list[InboxMessage]


class InboxAckRequest(BaseModel):
    message_ids: list[int]
