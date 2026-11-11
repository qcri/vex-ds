import google.generativeai as genai

# Replace with your actual API key
genai.configure(api_key="DUMMY_GOOGLE_API_KEY")

# Use the correct model name
model = genai.GenerativeModel("gemini-1.5-pro")  # Use gemini-1.5-pro instead of gemini-pro

# Generate AI suggestions
response = model.generate_content("How can I improve my resume?")
print(response.text)
