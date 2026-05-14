from fastapi import FastAPI

from guardrail.routes import router

app = FastAPI(title="guardrail")
app.include_router(router)
