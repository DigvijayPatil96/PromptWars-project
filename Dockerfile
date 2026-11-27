FROM nginx:1.27-alpine

# Remove default Nginx static site and server config
RUN rm -rf /usr/share/nginx/html/* /etc/nginx/conf.d/default.conf

# Copy custom Nginx configuration listening on Cloud Run port 8080
COPY nginx.conf /etc/nginx/conf.d/default.conf

# Copy static frontend application files only (100% client-side execution)
COPY index.html /usr/share/nginx/html/index.html
COPY style.css /usr/share/nginx/html/style.css
COPY script.js /usr/share/nginx/html/script.js

# Cloud Run routes HTTP traffic to port 8080 by default
EXPOSE 8080

CMD ["nginx", "-g", "daemon off;"]
