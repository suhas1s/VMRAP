from app import app, db, User

with app.app_context():

    # Find the admin account
    admin = User.query.filter_by(username="admin").first()

    if admin:

        # Delete admin account
        db.session.delete(admin)

        # Save changes
        db.session.commit()

        print("Admin account deleted successfully!")

    else:
        print("Admin account does not exist!")