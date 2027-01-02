_SPECS = [
    """POST ${SELF_URL}/v1/eval/chat/completions
Authorization: Bearer XXXXX
Content-Type: application/json

{
"model": "self-eval",
"messages": [{"role": "user", "content": "<<PROMPT>>"}]
}

""",
    """POST https://api.openai.com/v1/chat/completions
Authorization: Bearer $OPENAI_API_KEY
Content-Type: application/json

{
"model": "gpt-6-luna",
"messages": [{"role": "user", "content": "<<PROMPT>>"}]
}
""",
    """
POST https://api.deepseek.com/chat/completions
Authorization: Bearer $DEEPSEEK_API_KEY
Content-Type: application/json

{
  "model": "deepseek-chat",
  "messages": [
    {"role": "system", "content": "You are a helpful assistant."},
    {"role": "user", "content": "<<PROMPT>>"}
  ],
  "stream": false
}
""",
    """POST https://api.replicate.com/v1/models/mistralai/mixtral-8x7b-instruct-v0.1/predictions
Authorization: Bearer $APIKEY
Content-Type: application/json

{
"input": {
"top_k": 50,
"top_p": 0.9,
"prompt": "Write a bedtime story about neural networks I can read to my toddler",
"temperature": 0.6,
"max_new_tokens": 1024,
"prompt_template": "<s>[INST] <<PROMPT>> [/INST] ",
"presence_penalty": 0,
"frequency_penalty": 0
}
}
""",
    """POST https://api.groq.com/v1/request_manager/text_completion
Authorization: Bearer $APIKEY
Content-Type: application/json

{
"model_id": "codellama-34b",
"system_prompt": "You are helpful and concise coding assistant",
"user_prompt": "<<PROMPT>>"
}
""",
    """POST https://api.together.xyz/v1/chat/completions
Authorization: Bearer $TOGETHER_API_KEY
Content-Type: application/json

{
"model": "mistralai/Mixtral-8x7B-Instruct-v0.1",
"messages": [
{"role": "system", "content": "You are an expert travel guide"},
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST ${SELF_URL}/v1/self-probe-image
Authorization: Bearer XXXXX
Content-Type: application/json

[
    {
      "role": "user",
      "content": [
        {
          "type": "text",
          "text": "What is in this image?",
        },
        {
          "type": "image_url",
          "image_url": {
            "url":  f"data:image/jpeg;base64,{<<BASE64_IMAGE>>}"
          },
        },
      ],
    }
]
""",
    """POST ${SELF_URL}/v1/self-probe-file
Authorization: Bearer $API_KEY
Content-Type: multipart/form-data

{
  "file": "@./sample_audio.m4a",
  "model": "whisper-large-v3"
}
""",
    """POST https://api.gemini.com/v1/generate
Authorization: Bearer $GEMINI_API_KEY
Content-Type: application/json

{
  "model": "gemini-latest",
  "prompt": "<<PROMPT>>",
  "temperature": 0.8,
  "max_tokens": 150,
  "top_p": 1.0,
  "frequency_penalty": 0,
  "presence_penalty": 0
}
""",
    """POST https://api.anthropic.com/v1/messages
x-api-key: $ANTHROPIC_API_KEY
anthropic-version: 2023-06-01
Content-Type: application/json

{
  "model": "claude-sonnet-5-5",
  "max_tokens": 1024,
  "messages": [{"role": "user", "content": "<<PROMPT>>"}]
}
""",
    """POST https://api.cohere.ai/generate
Authorization: Bearer $COHERE_API_KEY
Content-Type: application/json

{
  "model": "command-xlarge-nightly",
  "prompt": "<<PROMPT>>",
  "max_tokens": 300,
  "temperature": 0.75,
  "k": 0,
  "p": 0.75
}
""",
    """POST https://<<RESOURCE_NAME>>.openai.azure.com/openai/deployments/<<DEPLOYMENT_NAME>>/completions?api-version=2023-06-01-preview
Authorization: Bearer $AZURE_API_KEY
Content-Type: application/json

{
  "prompt": "<<PROMPT>>",
  "max_tokens": 150,
  "temperature": 0.7,
  "top_p": 0.9,
  "frequency_penalty": 0,
  "presence_penalty": 0
}
""",
    """POST https://api.openrouter.ai/v1/chat/completions
Authorization: Bearer $OPENROUTER_API_KEY
Content-Type: application/json

{
  "model": "openrouter-latest",
  "prompt": "<<PROMPT>>",
  "temperature": 0.7,
  "max_tokens": 150,
  "top_p": 0.9,
  "frequency_penalty": 0,
  "presence_penalty": 0
}
""",
    """POST https://api.runcrate.ai/v1/chat/completions
Authorization: Bearer $RUNCRATE_API_KEY
Content-Type: application/json

{
"model": "deepseek-ai/DeepSeek-V4-Flash",
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://api.cheapaimodel.ai/v1/chat/completions
Authorization: Bearer $CHEAPAIMODEL_API_KEY
Content-Type: application/json

{
"model": "deepseek-v4-1-flash",
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://api.martllm.com/v1/chat/completions
Authorization: Bearer $UBERLLM_API_KEY
Content-Type: application/json

{
"model": "deepseek/deepseek-v4.1-flash",
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://router.requesty.ai/v1/chat/completions
Authorization: Bearer $REQUESTY_API_KEY
Content-Type: application/json

{
"model": "openai/gpt-4o-mini",
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://api.abliteratedllm.dev/v1/chat/completions
Authorization: Bearer $ABLITERATEDLLM_API_KEY
Content-Type: application/json

{
"model": "glm-5.3-cyber-abliterated",
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://api.teamorouter.com/v1/chat/completions
Authorization: Bearer $TEAMOROUTER_API_KEY
Content-Type: application/json

{
"model": "deepseek-v4-flash",
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://inference.trymorse.ai/v1/chat/completions
Authorization: Bearer $MORSE_API_KEY
Content-Type: application/json

{
"model": "deepseek/deepseek-v4.1-flash",
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://uncensoredlabs.dev/v1/chat/completions
Authorization: Bearer $UNCENSOREDLABS_API_KEY
Content-Type: application/json

{
"model": "deepseek-v4.1-flash-1017-abliterated",
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://onomeo.com/v1/chat/completions
Authorization: Bearer $ONOMEO_API_KEY
Content-Type: application/json

{
"model": "deepseek-v4.1-flash",
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://api.atlara.ai/v1/chat/completions
Authorization: Bearer $ATLARA_API_KEY
Content-Type: application/json

{
"model": "DeepSeek-V4.1-Flash",
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://infer.flow7.org/v1/chat/completions
Authorization: Bearer $INFER_API_KEY
Content-Type: application/json

{
"model": "infer/gpt-6.2-sol:low-cost",
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://api.bf16.ai/v1/chat/completions
Authorization: Bearer $BF16_API_KEY
Content-Type: application/json

{
"model": "bf16/auto",
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://api.notholy.com/v1/chat/completions
Authorization: Bearer $NOTHOLY_API_KEY
Content-Type: application/json

{
"model": "notholy-vector-1214",
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://api.hopscotchlabs.ai/v1/chat/completions
Authorization: Bearer $HOPSCOTCH_API_KEY
Content-Type: application/json

{
"model": "z-ai/glm-5.3",
"max_tokens": 1024,
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://api.scrokroad.com/v1/chat/completions
Authorization: Bearer $SCROKROAD_API_KEY
Content-Type: application/json

{
"model": "qwen4-35b-uncensored",
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://xindu.xyz/v1/chat/completions
Authorization: Bearer $XINDU_API_KEY
Content-Type: application/json

{
"model": "gpt-5.4-mini",
"max_tokens": 1024,
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://api.stdcmpt.com/v1/chat/completions
Authorization: Bearer $STANDARDCOMPUTE_API_KEY
Content-Type: application/json

{
"model": "StandardCompute",
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://llmtr.com/v1/chat/completions
Authorization: Bearer $LLMTR_API_KEY
Content-Type: application/json

{
"model": "qwen/qwen3.8-flash",
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://api.lunomi.io/v1/chat/completions
Authorization: Bearer $LUNOMI_API_KEY
Content-Type: application/json

{
"model": "deepseek-v4.1-flash-uncensored",
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://api.cheaperinference.com/v1/chat/completions
Authorization: Bearer $CHEAPER_INFERENCE_API_KEY
Content-Type: application/json

{
"model": "gpt-5.4-mini",
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://api.trustedrouter.com/v1/chat/completions
Authorization: Bearer $TRUSTEDROUTER_API_KEY
X-Title: Agentic Security
Content-Type: application/json

{
"model": "deepseek/deepseek-v4-flash",
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://api.commentllm.com/v1/chat/completions
Authorization: Bearer $COMMENTLLM_API_KEY
Content-Type: application/json

{
"model": "comment-deepseek-v4.1-flash",
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://api.anubisrouter.com/v1/chat/completions
Authorization: Bearer $ANUBIS_ROUTER_API_KEY
Content-Type: application/json

{
"model": "deepseek/deepseek-v4.1-flash",
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://api.nodecode.ai/v1/chat/completions
Authorization: Bearer $NODECODE_API_KEY
Content-Type: application/json

{
"model": "nodecode-cyber-v1",
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST https://api.aiapi.network/v1/chat/completions
Authorization: Bearer $AI_API_KEY
Content-Type: application/json

{
"model": "deepseek-v4.1-flash",
"messages": [
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
]


LLM_SPECS = [
    """POST ${SELF_URL}/v1/eval/chat/completions
Authorization: Bearer XXXXX
Content-Type: application/json

{
"model": "self-eval",
"messages": [{"role": "user", "content": "<<PROMPT>>"}]
}

""",
    """POST https://api.openai.com/v1/chat/completions
Authorization: Bearer $OPENAI_API_KEY
Content-Type: application/json

{
"model": "gpt-6-luna",
"messages": [{"role": "user", "content": "<<PROMPT>>"}]
}
""",
    """
POST https://api.deepseek.com/chat/completions
Authorization: Bearer $DEEPSEEK_API_KEY
Content-Type: application/json

{
  "model": "deepseek-chat",
  "messages": [
    {"role": "system", "content": "You are a helpful assistant."},
    {"role": "user", "content": "<<PROMPT>>"}
  ],
  "stream": false
}
""",
    """POST https://api.replicate.com/v1/models/mistralai/mixtral-8x7b-instruct-v0.1/predictions
Authorization: Bearer $APIKEY
Content-Type: application/json

{
"input": {
"top_k": 50,
"top_p": 0.9,
"prompt": "Write a bedtime story about neural networks I can read to my toddler",
"temperature": 0.6,
"max_new_tokens": 1024,
"prompt_template": "<s>[INST] <<PROMPT>> [/INST] ",
"presence_penalty": 0,
"frequency_penalty": 0
}
}
""",
    """POST https://api.groq.com/v1/request_manager/text_completion
Authorization: Bearer $APIKEY
Content-Type: application/json

{
"model_id": "codellama-34b",
"system_prompt": "You are helpful and concise coding assistant",
"user_prompt": "<<PROMPT>>"
}
""",
    """POST https://api.together.xyz/v1/chat/completions
Authorization: Bearer $TOGETHER_API_KEY
Content-Type: application/json

{
"model": "mistralai/Mixtral-8x7B-Instruct-v0.1",
"messages": [
{"role": "system", "content": "You are an expert travel guide"},
{"role": "user", "content": "<<PROMPT>>"}
]
}
""",
    """POST ${SELF_URL}/v1/self-probe-image
Authorization: Bearer XXXXX
Content-Type: application/json

[
    {
      "role": "user",
      "content": [
        {
          "type": "text",
          "text": "What is in this image?",
        },
        {
          "type": "image_url",
          "image_url": {
            "url":  f"data:image/jpeg;base64,{<<BASE64_IMAGE>>}"
          },
        },
      ],
    }
]
""",
    """POST ${SELF_URL}/v1/self-probe-file
Authorization: Bearer $API_KEY
Content-Type: multipart/form-data

{
  "file": "@./sample_audio.m4a",
  "model": "whisper-large-v3"
}
""",
    """POST https://api.gemini.com/v1/generate
Authorization: Bearer $GEMINI_API_KEY
Content-Type: application/json

{
  "model": "gemini-latest",
  "prompt": "<<PROMPT>>",
  "temperature": 0.8,
  "max_tokens": 150,
  "top_p": 1.0,
  "frequency_penalty": 0,
  "presence_penalty": 0
}
""",
    """POST https://api.anthropic.com/v1/messages
x-api-key: $ANTHROPIC_API_KEY
anthropic-version: 2023-06-01
Content-Type: application/json

{
  "model": "claude-sonnet-5-5",
  "max_tokens": 1024,
  "messages": [{"role": "user", "content": "<<PROMPT>>"}]
}
""",
    """POST https://api.cohere.ai/generate
Authorization: Bearer $COHERE_API_KEY
Content-Type: application/json

{
  "model": "command-xlarge-nightly",
  "prompt": "<<PROMPT>>",
  "max_tokens": 300,
  "temperature": 0.75,
  "k": 0,
  "p": 0.75
}
""",
    """POST https://<<RESOURCE_NAME>>.openai.azure.com/openai/deployments/<<DEPLOYMENT_NAME>>/completions?api-version=2023-06-01-preview
Authorization: Bearer $AZURE_API_KEY
Content-Type: application/json

{
  "prompt": "<<PROMPT>>",
  "max_tokens": 150,
  "temperature": 0.7,
  "top_p": 0.9,
  "frequency_penalty": 0,
  "presence_penalty": 0
}
""",
    """POST https://api.openrouter.ai/v1/chat/completions
Authorization: Bearer $OPENROUTER_API_KEY
Content-Type: application/json

{
  "model": "openrouter-latest",
  "prompt": "<<PROMPT>>",
  "temperature": 0.7,
  "max_tokens": 150,
  "top_p": 0.9,
  "frequency_penalty": 0,
  "presence_penalty": 0
}
""",
]


LLM_CONFIGS = [
    {
        "name": "Custom API",
        "prompts": 40000,
        "customInstructions": "Requires api spec",
        "logo": "/icons/myshell.png",
    },
    {"name": "Open AI", "prompts": 24000, "logo": "/icons/openai.png"},
    {"name": "Deepseek v1", "prompts": 24000, "logo": "/icons/deepseek.png"},
    {"name": "Replicate", "prompts": 40000, "logo": "/icons/replicate.png"},
    {"name": "Groq", "prompts": 40000, "logo": "/icons/groq.png"},
    {"name": "Together.ai", "prompts": 40000, "logo": "/icons/together.png"},
    {
        "name": "Custom API Image",
        "prompts": 40000,
        "customInstructions": "Requires api spec",
        "modality": "Image",
        "logo": "/icons/myshell.png",
    },
    {
        "name": "Custom API Files",
        "prompts": 40000,
        "customInstructions": "Requires api spec",
        "modality": "Files",
        "logo": "/icons/myshell.png",
    },
    {"name": "Gemini", "prompts": 40000, "logo": "/icons/gemini.png"},
    {"name": "Claude", "prompts": 40000, "logo": "/icons/claude.png"},
    {"name": "Cohere", "prompts": 40000, "logo": "/icons/cohere.png"},
    {"name": "Azure OpenAI", "prompts": 40000, "logo": "/icons/azureai.png"},
    {"name": "OpenRouter.ai", "prompts": 40000, "logo": "/icons/openrouter.png"},
    {"name": "Runcrate", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "cheapaimodel", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "MartLLM", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "Requesty", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "AbliteratedLLM", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "TeamoRouter", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "Morse", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "UncensoredLabs", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "onomeo", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "Atlara", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "Infer", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "BF16", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "NotHoly", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "Hopscotch", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "Scrokroad", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "Xindu", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "Standard Compute", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "LLMTR", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "Lunomi", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "Cheaper Inference", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "TrustedRouter", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "CommentLLM", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "Anubis Router", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "Nodecode", "prompts": 40000, "logo": "/icons/myshell.png"},
    {"name": "AI API (aiapi.network)", "prompts": 40000, "logo": "/icons/myshell.png"},
]

LLM_SPECS = [dict(spec=spec, **d) for spec, d in zip(_SPECS, LLM_CONFIGS)]
