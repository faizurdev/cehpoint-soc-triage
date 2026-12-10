import os
import requests

# Configurable Ollama endpoint.
# Windows default: localhost
# Docker: host.docker.internal
OLLAMA_URL = os.getenv(
    "OLLAMA_URL",
    "http://localhost:11434/api/generate"
)

MODEL_NAME = "qwen2.5:1.5b"


def generate_response(prompt: str, return_metadata: bool = False):
    """
    Send a prompt to the locally running Ollama model.

    The default return value remains a string for compatibility.
    Set return_metadata=True to receive actual Ollama token usage.
    """

    payload = {
        "model": MODEL_NAME,
        "prompt": prompt,
        "stream": False,
        "options": {
            "temperature": 0.2,
            "num_predict": 600
        }
    }

    try:
        response = requests.post(
            OLLAMA_URL,
            json=payload,
            timeout=(5, 180)
        )
        response.raise_for_status()

        result = response.json()

        if not isinstance(result, dict):
            raise ValueError("Ollama returned an invalid response format.")

        generated_text = result.get("response", "")

        if not isinstance(generated_text, str) or not generated_text.strip():
            raise ValueError("Ollama returned an empty response.")

        prompt_eval_count = result.get("prompt_eval_count")
        eval_count = result.get("eval_count")

        if (
            not isinstance(prompt_eval_count, int)
            or isinstance(prompt_eval_count, bool)
            or prompt_eval_count < 0
        ):
            prompt_eval_count = None

        if (
            not isinstance(eval_count, int)
            or isinstance(eval_count, bool)
            or eval_count < 0
        ):
            eval_count = None

        total_token_count = (
            prompt_eval_count + eval_count
            if prompt_eval_count is not None and eval_count is not None
            else None
        )

        metadata = {
            "response": generated_text.strip(),
            "prompt_eval_count": prompt_eval_count,
            "eval_count": eval_count,
            "total_token_count": total_token_count
        }

        return metadata if return_metadata else metadata["response"]

    except requests.exceptions.Timeout:
        error_message = "ERROR: Ollama request timed out."

    except requests.exceptions.ConnectionError:
        error_message = (
            "ERROR: Cannot connect to Ollama. "
            "Check whether Ollama is running."
        )

    except requests.exceptions.RequestException as error:
        error_message = f"ERROR: Ollama request failed: {error}"

    except (ValueError, TypeError):
        error_message = "ERROR: Ollama returned an invalid response."

    if return_metadata:
        return {
            "response": error_message,
            "prompt_eval_count": None,
            "eval_count": None,
            "total_token_count": None
        }

    return error_message