"""
GraphQL Router - GraphQL endpoint

Provides GraphQL API endpoint with query, mutation, and subscription support.
"""

from fastapi import APIRouter, Depends
from strawberry.fastapi import GraphQLRouter
from siorf.api.auth.dependencies import get_current_user_dependency
from .schema import schema

router = APIRouter()


def get_context(user: dict = Depends(get_current_user_dependency)):
    """
    Get GraphQL context.
    
    Args:
        user: Current user
        
    Returns:
        Context dictionary
    """
    return {"user": user}


# Create GraphQL router
graphql_app = GraphQLRouter(schema, context_getter=get_context)

# Mount GraphQL endpoint
router.include_router(graphql_app, prefix="/graphql", tags=["graphql"])

