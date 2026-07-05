from pydantic import BaseModel


class StoryEvent(BaseModel):
    order: int
    title: str
    description: str
