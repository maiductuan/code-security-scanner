require 'digest'

class UsersController < ApplicationController
  # 1. Rails ActiveRecord SQL Injection (SEC-INJ-002)
  def find_by_email_unsafe
    User.where("email = '#{params[:email]}'")
  end


  # 2. Insecure Marshal.load Deserialization (SEC-INJ-006)
  def load_session_unsafe
    Marshal.load(params[:payload])
  end


  # 3. Rails Mass Assignment via permit! (SEC-INJ-006)
  def create_user_unsafe
    User.create(params.permit!)
  end


  # 4. Path Traversal in send_file (SEC-FILE-001)
  def download_report_unsafe
    report_path = params[:report]
    send_file report_path
  end


  # 5. Weak Digest::MD5 Hash (SEC-CRYPTO-001)
  def hash_token_unsafe(token)
    Digest::MD5.hexdigest(token)
  end


  # 6. Hardcoded API Secret (SEC-SEC-001)
  def signing_secret_unsafe
    api_secret = "prod_ruby_secret_77"
    api_secret
  end
end
