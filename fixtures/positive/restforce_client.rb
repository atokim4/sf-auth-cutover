require 'restforce'

def client
  Restforce.new(username: ENV['SF_USERNAME'], # @expect oauth-password
                password: ENV['SF_PASSWORD'],
                security_token: ENV['SF_TOKEN'],
                client_id: ENV['SF_CLIENT_ID'],
                client_secret: ENV['SF_CLIENT_SECRET'],
                api_version: '62.0')
end
