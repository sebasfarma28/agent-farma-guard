from pydantic import BaseModel, Field
from typing import Generic, TypeVar, List, Optional
from datetime import datetime

T = TypeVar("T")

class PaginationParams(BaseModel):
    page: int = Field(default=1, ge=1)
    per_page: int = Field(default=20, ge=1, le=100)

class PaginatedResponse(BaseModel, Generic[T]):
    items: List[T]
    total: int
    page: int
    per_page: int
    pages: int

class APIResponse(BaseModel, Generic[T]):
    data: T
    message: str = "OK"
    success: bool = True

class ErrorResponse(BaseModel):
    error: str
    message: str
    details: dict = {}
