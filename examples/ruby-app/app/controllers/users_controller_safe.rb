require 'digest'
require 'json'

class UsersControllerSafe < ApplicationController
  # 1. Safe Parameterized ActiveRecord Query
  def find_by_email_safe
    User.where(email: params[:email])
  end


  # 2. Safe JSON Parsing instead of Marshal.load
  def load_session_safe
    JSON.parse(params[:payload])
  end


  # 3. Safe Strong Parameters Allowlist
  def create_user_safe
    User.create(params.require(:user).permit(:name, :email))
  end


  # 4. Safe Static Report Path
  def download_report_safe
    send_file Rails.root.join("public", "report.pdf")
  end


  # 5. Strong SHA-256 Digest
  def hash_token_safe(token)
    Digest::SHA256.hexdigest(token)
  end


  # 6. Environment Variable Secret Lookup
  def signing_secret_safe
    ENV.fetch("API_SECRET")
  end
end
